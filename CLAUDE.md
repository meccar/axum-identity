# axum-identity

Rust library crate modelled on ASP.NET Core Identity: users, roles, claims, external logins, tokens, password policy and lockout over SQLx (SQLite, PostgreSQL, MySQL). Version 0.1.0, unstable API. Sessions are opaque bearer tokens; the `web` feature adds Axum middleware, extractors and error responses, and `mfa` two-factor sign-in (TOTP, recovery codes). Browsers get them in a cookie, with the origin of each request checked.

## Commands

```bash
make verify        # format-check + lint + check + test: the gate CI runs
make format        # cargo fmt --all
make audit         # cargo audit
```

PostgreSQL and MySQL tests **pass without running** (they print `NOT RUN`) unless their URL is set. After touching stores, helpers, migrations or `cfg` gates, run every backend. Tests create and drop their own databases, so use a disposable server:

```bash
TEST_POSTGRES_URL=postgres://... TEST_MYSQL_URL=mysql://... make test-databases
```

The Docker targets in `makefile` refer to `docker/compose.yml`, which does not exist.

## Layout

| Path | Contents |
| --- | --- |
| `src/core/abstractions` | Traits: `T*Manager`, `*Store`, `Repository`, `SqlEntity`, `Dialect`, `PasswordHasher` |
| `src/core/{entities,errors,config.rs}` | Data types, `IdentityError<E>`, `IdentityOptions` |
| `src/services/identity` | Manager implementations: business rules live here |
| `src/infra/stores` | `BaseStore<DB, E>` (generic SQL) and one file per entity |
| `src/infra/{security,helpers,migrations.rs}` | Hashers, TOTP and `SecretKeys` (`mfa`), dialect glue, embedded migrator |
| `src/web` | Session middleware (bearer and cookie), CSRF check, rate limit layers, extractors, `authorize`, `IntoResponse` for `IdentityError` (feature `web`) |
| `migrations/{sqlite,postgres,mysql}` | One schema per backend, kept in step |
| `tests/contract` | Behaviour every backend must share, compiled into each `tests/<backend>.rs` |

## Conventions

- Edition 2024, MSRV 1.94 (`rust-version`), hard tabs, 100 columns. `unsafe` is forbidden; Clippy `all` is denied, and CI turns `pedantic` warnings into errors.
- Traits return `impl Future<Output = ...> + Send`; implementations use `async fn`. No `async-trait`, no boxed futures.
- Manager traits are prefixed `T` (`TRoleManager`), implementations are not (`RoleManager`). Public API is re-exported from `src/lib.rs`.
- Stores return the backend error. `IdentityManager` and `SignInManager` wrap it in `IdentityError::Store`; the other managers pass it through.
- Fallible public functions document `# Errors`.
- Names and emails are normalized in the manager, not the store. Store lookups expect normalized input.
- Build SQL with `QueryBuilder` and `push_bind`. Only constants, `DB::quote`d identifiers that passed `checked_column`, and integers may be formatted into SQL.

## Rules

- **A schema change touches all three backends**, the entity, its `SqlEntity::COLUMNS` and its `bind_columns` (same order).
- Once a version is released, never edit its migrations: add a new timestamped file. MySQL files hold one statement each, because its DDL cannot be rolled back.
- `UserRole`, `UserLogin` and `UserToken` have composite keys. An entity lists its key in `SqlEntity::KEY_COLUMNS` and its other unique keys in `UNIQUE_KEYS`, and `Entity::Id` holds the whole key. Build key conditions with `push_key`, never with part of a key.
- MySQL's default collation ignores case and accents, and `ON DUPLICATE KEY UPDATE` reacts to any unique key. Give compared text columns, IDs included, `utf8mb4_0900_bin`, and upsert only through `bulk_upsert`. A foreign key needs the same collation on both sides.
- IDs are stored as text of at most 36 characters. A new text column needs its limit in `SqlEntity::texts`, the same on every backend.
- Compare role names with `normalize_role_name` everywhere, and user names and emails with the manager's `normalize_*`. All use `core::normalization::normalize`; after changing it, `renormalize_users` has to run. External login keys are never normalized.
- A SQLite pass does not show that PostgreSQL or MySQL works: SQLite ignores most type mismatches. Quote SQLite names with `DB::quote` (backticks): it reads an unknown `"column"` as a string literal.
- **Never decide on a user you read earlier.** Save through `IdentityManager::update`, which checks `concurrency_stamp`. Change a copy (`change`), so that a failed save leaves the caller's user as it was. Put counters and security checks in the same SQL statement as the write (`complete_sign_in`, `record_failed_access`).
- `lockout_end` belongs to administrators, `auto_lockout_end` to failed sign-ins. Failure handling must never write `lockout_end`, and neither it nor a hash upgrade may renew `concurrency_stamp`: that would let anyone make other changes fail. An administrator's lockout renews both stamps, so that lifting it revives nothing.
- Never log, return or serialize `password_hash`, `security_stamp` or a token. `UserAccount` and `UserToken` must not implement `Serialize` or `Deserialize`, and redact secrets in `Debug`; return `UserProfile`. A new secret type does the same.
- A refused sign-in must not show why: unknown user, wrong password and lockout give the same `SignInResult` after one hash and the same statements. The reason goes in `SignInAttempt::failure`. `NotAllowed` confirms a password, so it needs `complete_sign_in` too.
- Hash only through `HashingPool` (the `_async` methods), never on an async thread or while holding a connection. Pass `IdentityError::Busy` on at once: count nothing, and treat known and unknown users alike.
- Tokens are issued with `issue_token` and a `TokenPurpose`, sessions with `SessionStore::issue_session`, and only their hash is stored. A statement that extends or renews a session must check itself that it is live (`push_token`) and never revive it. A change to user and session locks the user first (`update_user_and_session`). Clear `attempts` only together with a new token. An unknown sign-in time or method stays `NULL`. A credential is checked and used up in one statement. Whatever should end sessions and pending resets rotates `security_stamp`.
- An address becomes confirmed only through `SecurityTokenStore::confirm_contact` or a `*_without_proof` method. `create` and `update` refuse the flags. A new address, phone number or user name renews `security_stamp`.
- Delete tokens by `token_hash`. On MySQL, a condition on another column also locks live tokens, and deadlocks.
- Rules for passwords belong in `validate_password`, for new passwords only, never in sign-in. A hasher that cannot take some input says so in `check_input`, and `imitate` has to cope with it, or it tells who exists.
- `SuccessRehashNeeded` only if the new hash is stronger. Tests use `FastHasher` from `tests/common`, because `Argon2PasswordHasher::new` refuses weak settings.
- Cookies work only through `authenticate_with`, which checks the origin **before** the session, signed in or not. Only the scheme `Bearer` is exempt. A token in a cookie never bypasses it, and a missing or ambiguous header refuses.
- A rate limit is asked before looking for a user or hashing, with the name as typed in. No credential may rely on one.
- A second factor is checked only in `TwoFactorManager::check_factor`: count first, then compare, then use up the code in one statement. Only that may put `AuthMethod::SecondFactor` into a session, and no public method may take a host's word for it. `create` and `update` refuse a changed `two_factor_enabled`.
- A secret that has to be read back goes through `SecretProtector`, with a context that names its purpose and owner. An error there counts no attempt.
- On MySQL, an `UPDATE` or `DELETE` that finds no row, or a range, locks the gap, and an insert after it deadlocks between different users. In a transaction, `SELECT` first and then write by the whole key.
- `count_code_attempt` depends on MySQL assigning from left to right: a column is read before it is written.
- A change that could take over the account needs a fresh proof, checked by the manager (`find_recently_authenticated_user`).
- `tests/sqlite/example.rs` runs `examples/axum_auth.rs`, `browser_example.rs` runs `examples/browser_app.rs`, and README Rust blocks are doctests: keep both on real APIs.
- New security behaviour needs a negative test (wrong, expired, reused, locked).

## Known critical defects

None known, and no high ones. Open medium ones: IMP-1 and IMP-5 in `docs/feature-matrix.md`.

## Documentation

- [docs/architecture.md](docs/architecture.md): layers, request flows, extension points
- [docs/feature-matrix.md](docs/feature-matrix.md): what exists compared with ASP.NET Core Identity
- [docs/database-design.md](docs/database-design.md): schema, compatibility matrix, DB-* findings
- [docs/security-model.md](docs/security-model.md): guarantees, gaps, SEC-* findings
- [docs/upgrading.md](docs/upgrading.md): upgrade steps, backups, mixed versions
- [docs/release-readiness-audit.md](docs/release-readiness-audit.md): verdict, evidence and what blocks a release
- [docs/implementation-roadmap.md](docs/implementation-roadmap.md): prioritized work (R-*), dependencies, acceptance criteria

When `README.md` disagrees with the code, trust the code.
