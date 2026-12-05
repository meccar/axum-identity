# PR: Add automatic identity migrations

## Task 1 audit

### SqlEntity schema source of truth

| Entity | TABLE | COLUMNS (in bind order) | ID_COLUMN | Rust field types |
|---|---|---|---|---|
| `UserAccount<TId>` | `user_accounts` | `id`, `user_name`, `normalized_user_name`, `email`, `normalized_email`, `email_confirmed`, `password_hash`, `security_stamp`, `concurrency_stamp`, `phone_number`, `phone_number_confirmed`, `two_factor_enabled`, `lockout_end`, `lockout_enabled`, `access_failed_count` | `id` | `TId`; `Option<String>`; `Option<String>`; `Option<String>`; `Option<String>`; `bool`; `Option<String>`; `Option<String>`; `Option<String>`; `Option<String>`; `bool`; `bool`; `Option<String>`; `bool`; `i32` |
| `Role<TId>` | `roles` | `id`, `name`, `normalized_name`, `concurrency_stamp` | `id` | `TId`; `Option<String>`; `Option<String>`; `Option<String>` |
| `UserRole<TId>` | `user_roles` | `user_id`, `role_id` | `user_id` (defaulted in `SqlEntity`; composite PK in SQL) | `TId`, `TId` |
| `UserClaim<TId>` | `user_claims` | `id`, `user_id`, `claim_type`, `claim_value` | `id` | `TId`; `TId`; `Option<String>`; `Option<String>` |
| `UserLogin<TId>` | `user_logins` | `login_provider`, `provider_key`, `provider_display_name`, `user_id` | `login_provider` (composite PK in SQL; default is not this entity's composite identity) | `String`; `String`; `String`; `TId` |
| `UserToken<TId>` | `user_tokens` | `user_id`, `login_provider`, `name`, `value` | `user_id` (composite PK in SQL; default is not this entity's composite identity) | `TId`; `String`; `String`; `Option<String>` |

No `RoleClaim` or role-claim entity exists in the repository.

### Existing SQLite/manual-DDL/concrete-backend audit

Before implementation:

- `README.md`: hard-coded `SqlitePool::connect("sqlite::memory:")`; hand-written `CREATE TABLE user_accounts` through `sqlx::query`; stale SQLite-only setup and migration text.
- `examples/basic.rs`: already features a backend alias, but did not migrate; no manual DDL. It used concrete SQLx aliases only in existing `#[cfg(feature = ...)]` blocks.
- `src/infra/stores/base_store.rs`: switches only on `DB::NAME` and names `SQLite`, `PostgreSQL`, and `MySQL` in generic SQL logic.
- `src/infra/helpers/dialect.rs`: concrete `sqlx::Postgres`, `sqlx::Sqlite`, and `sqlx::MySql` implementations are gated by matching Cargo features.
- `src/infra/helpers/rows_affected.rs`: concrete SQLx result types are gated by backend features.
- `src/infra/helpers/table_entity.rs`: concrete SQLite row support is gated.
- `src/core/config.rs`: enum names `Sqlite` and `Postgres`, but no concrete sqlx backend names.
- No manual `CREATE TABLE`, `CREATE INDEX`, or `sqlx::query` usage existed under `src/` outside the README before this change.

### Concrete SQLx backend names outside feature gates

- The audit found no concrete `sqlx::Sqlite`, `sqlx::Postgres`, or `sqlx::MySql` names outside gated blocks under `src/`; existing concrete references are in feature-gated files or gated example aliases.
- `README.md` also named SQLite/PostgreSQL/MySQL, as documentation, and is updated to backend-specific setup below.

## Implementation notes

- Migrations use text-like ID storage for the v0.1 key design: `TEXT`/`VARCHAR(36)` IDs and no separate migrations by key type.
- Supported migration key types: `String`. `Uuid` remains a runtime entity ID implementation, but is not guaranteed by the generated migrations for PostgreSQL/MySQL in this v0.1 implementation. `i64` is not an `IdentityId` and is not supported by the schema or migration API.
- `lockout_end` is `Option<String>`; there is no chrono/time dependency. PostgreSQL uses `TIMESTAMPTZ`, MySQL uses `DATETIME(6)`, and SQLite uses `TEXT`, preserving the existing String representation.
- SQLx SQLite 0.9 enables `PRAGMA foreign_keys=ON` by default. The migration still declares foreign keys for all child tables.
- SQLx 0.9 supports `Migrator::set_ignore_missing(true)` and `dangerous_set_table_name(...)`. The identity migrator uses `_sqlx_identity_migrations`, while unrelated SQLx migrations continue to use `_sqlx_migrations`.

## Verification

- SQLite migration/store integration test passes, including two migrations and unrelated SQLx migration history.
- `cargo fmt --check` passes.
- Clippy passes with SQLite, PostgreSQL, MySQL, and all-feature configurations.
- PostgreSQL/MySQL container tests are gated and use `TEST_DATABASE_URL`; Docker execution was not available to verify live containers.

## Breaking changes

- No existing public Rust signatures were removed or changed.
- `IdentityOptions` gained `auto_migrate: bool`, defaulting to `false`; it remains serde-deserializable with `#[serde(default)]`.
- `DatabaseProvider` gained `MySql` and `IdentityConfig::mysql()`.

## Unable to verify / remaining uncertainty

- Live PostgreSQL/MySQL testcontainers execution could not be verified in this environment.
- The migrations are strongest for `String` IDs. UUID SQLx encoding is implemented by the dependency, but not verified against all backends. `i64` was never implemented by `IdentityId` and is unsupported in v0.1.
- SQLx 0.9.1 was verified locally to support custom migration table names and `set_ignore_missing`; behavior is documented in code and README.
