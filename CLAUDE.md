# axum-identity

Rust library crate modelled on ASP.NET Core Identity: users, roles, claims, external logins, tokens, password policy and lockout over SQLx (SQLite, PostgreSQL, MySQL). Version 0.1.0, unstable API. There is no cookie/session/bearer layer yet; the `web` feature only maps errors to HTTP responses.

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
| `src/web` | `IntoResponse` for `IdentityError` (feature `web`) |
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
- `SqlEntity::ID_COLUMN` defaults to `"id"`. `UserRole`, `UserLogin` and `UserToken` have composite keys and no `id`, so the generic by-id methods are broken for them (DB-3).
- A SQLite pass does not show that PostgreSQL or MySQL works: SQLite ignores most type mismatches. Quote SQLite names with `DB::quote` (backticks): it reads an unknown `"column"` as a string literal.
- **Never decide on a user you read earlier.** Save through `IdentityManager::update`, which checks `concurrency_stamp`. Put counters and security checks in the same SQL statement as the write (`complete_sign_in`, `record_failed_access`).
- `lockout_end` belongs to administrators, `auto_lockout_end` to failed sign-ins. Failure handling must never write `lockout_end`, and neither it nor a hash upgrade may renew `concurrency_stamp`: that would let anyone make other changes fail.
- Never log, return or serialize `password_hash` or `security_stamp`. `UserAccount` derives `Serialize` and `Debug` with both included, so map it to a response type.
- New security behaviour needs a negative test (wrong, expired, reused, locked).

## Known critical defects

Check these before building on the affected area. Remove an entry when its fix lands.

- **SEC-2**: The password reset token is the user's security stamp: no expiry or purpose.

## Documentation

- [docs/architecture.md](docs/architecture.md): layers, request flows, extension points
- [docs/feature-matrix.md](docs/feature-matrix.md): what exists compared with ASP.NET Core Identity
- [docs/database-design.md](docs/database-design.md): schema, compatibility matrix, DB-* findings
- [docs/security-model.md](docs/security-model.md): guarantees, gaps, SEC-* findings
- [docs/upgrading.md](docs/upgrading.md): upgrade steps, backups, mixed versions
- [docs/implementation-roadmap.md](docs/implementation-roadmap.md): prioritized work (R-*), dependencies, acceptance criteria

`README.md` is out of date in places (listed in the feature matrix). When it disagrees with the code, trust the code.
