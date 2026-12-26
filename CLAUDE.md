# axum-identity

Rust library crate modelled on ASP.NET Core Identity: users, roles, claims, external logins, tokens, password policy and lockout over SQLx (SQLite, PostgreSQL, MySQL). Version 0.1.0, unstable API. Sessions are opaque bearer tokens; the `web` feature adds Axum middleware, extractors and error responses. No cookie sessions yet.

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
| `src/infra/{security,helpers,migrations.rs}` | Hashers, dialect glue, embedded migrator |
| `src/web` | Session middleware, extractors, `authorize`, `IntoResponse` for `IdentityError` (feature `web`) |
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
- MySQL's default collation ignores case and accents, and `ON DUPLICATE KEY UPDATE` reacts to any unique key. Give compared text columns `utf8mb4_0900_bin`, and upsert only through `bulk_upsert`.
- Compare role names with `normalize_role_name` everywhere, and user names and emails with the manager's `normalize_*`. All use `core::normalization::normalize`; after changing it, `renormalize_users` has to run. External login keys are never normalized.
- A SQLite pass does not show that PostgreSQL or MySQL works: SQLite ignores most type mismatches. Quote SQLite names with `DB::quote` (backticks): it reads an unknown `"column"` as a string literal.
- **Never decide on a user you read earlier.** Save through `IdentityManager::update`, which checks `concurrency_stamp`. Put counters and security checks in the same SQL statement as the write (`complete_sign_in`, `record_failed_access`).
- `lockout_end` belongs to administrators, `auto_lockout_end` to failed sign-ins. Failure handling must never write `lockout_end`, and neither it nor a hash upgrade may renew `concurrency_stamp`: that would let anyone make other changes fail. An administrator's lockout renews both stamps, so that lifting it revives nothing.
- Never log, return or serialize `password_hash`, `security_stamp` or a token. `UserAccount` and `UserToken` must not implement `Serialize` or `Deserialize`, and redact secrets in `Debug`; return `UserProfile`. A new secret type does the same.
- A refused sign-in must not show why: unknown user, wrong password and lockout give the same `SignInResult` after one hash and the same statements. The reason goes in `SignInAttempt::failure`. `NotAllowed` confirms a password, so it needs `complete_sign_in` too.
- Hash only through `HashingPool` (the `_async` methods), never on an async thread or while holding a connection. Pass `IdentityError::Busy` on at once: count nothing, and treat known and unknown users alike.
- Tokens are issued with `issue_token` and a `TokenPurpose`, sessions with `SessionStore::issue_session`, and only their hash is stored. A statement that extends or renews a session must check itself that it is live (`push_token`) and never revive it. A change to user and session locks the user first (`update_user_and_session`). Clear `attempts` only together with a new token. An unknown sign-in time or method stays `NULL`. A credential is checked and used up in one statement. Whatever should end sessions and pending resets rotates `security_stamp`.
- An address becomes confirmed only through `SecurityTokenStore::confirm_contact` or a `*_without_proof` method. `create` and `update` refuse the flags. A new address, phone number or user name renews `security_stamp`.
- Delete tokens by `token_hash`. On MySQL, a condition on another column also locks live tokens, and deadlocks.
- Rules for passwords belong in `validate_password`, for new passwords only, never in sign-in. A hasher that cannot take some input says so in `check_input`, and `imitate` has to cope with it, or it tells who exists.
- `SuccessRehashNeeded` only if the new hash is stronger. Tests use `FastHasher` from `tests/common`, because `Argon2PasswordHasher::new` refuses weak settings.
- `tests/sqlite/example.rs` runs `examples/axum_auth.rs`, and README Rust blocks are doctests: keep both on real APIs.
- New security behaviour needs a negative test (wrong, expired, reused, locked).

## Known critical defects

None open, and no high ones. See the documents below.

## Documentation

- [docs/architecture.md](docs/architecture.md): layers, request flows, extension points
- [docs/feature-matrix.md](docs/feature-matrix.md): what exists compared with ASP.NET Core Identity
- [docs/database-design.md](docs/database-design.md): schema, compatibility matrix, DB-* findings
- [docs/security-model.md](docs/security-model.md): guarantees, gaps, SEC-* findings
- [docs/upgrading.md](docs/upgrading.md): upgrade steps, backups, mixed versions
- [docs/implementation-roadmap.md](docs/implementation-roadmap.md): prioritized work (R-*), dependencies, acceptance criteria

When `README.md` disagrees with the code, trust the code.
