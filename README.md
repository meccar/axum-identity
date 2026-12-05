# axum-identity

Membership and authentication for [Axum](https://github.com/tokio-rs/axum), inspired by [ASP.NET Core Identity](https://learn.microsoft.com/aspnet/core/security/authentication/identity).

> **Status: early development (`0.1.0`).** The API is unstable and will change. Not yet recommended for production use.

## Why

If you come from ASP.NET Core, you know the pattern: a `UserManager`, a `RoleManager`, pluggable stores, and one options object that controls password rules and lockout. `axum-identity` brings the same model to Rust, built on `sqlx` and `axum`.

## Features

- Generic entities for users, roles, claims, external logins, user roles and tokens
- SQL stores backed by `sqlx`, with SQLite, PostgreSQL and MySQL feature flags
- String and UUID identity IDs through `IdentityId`
- Password hashing behind `PasswordHasher`, with `BcryptPasswordHasher` behind the `bcrypt` feature
- ASP.NET-style `IdentityOptions`: password, lockout, user and sign-in rules
- `IdentityBuilder` for combining a SQLx pool, key type and options (without a `build()` implementation yet)
- Axum integration module behind the `web` feature (currently re-exports `IdentityManager`; no extractors or handlers are implemented)
- `#![forbid(unsafe_code)]`, strict Clippy lints

## Installation

```toml
[dependencies]
axum-identity = { git = "https://github.com/meccar/axum-identity" }
```

Not yet published on crates.io. Requires Rust 1.94 or newer (edition 2024).

### Feature flags

| Feature    | Default | Description                                          |
| ---------- | ------- | ---------------------------------------------------- |
| `sqlite`   | yes     | Enables `sqlx/sqlite`                                |
| `postgres` | no      | Enables `sqlx/postgres`                              |
| `mysql`    | no      | Enables `sqlx/mysql`                                 |
| `bcrypt`   | yes     | Enables `BcryptPasswordHasher`                       |
| `web`      | yes     | Enables the Axum dependency and `axum_identity::web` |

Pick only what you need:

```toml
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres", "bcrypt", "web"] }
```

## Quick start

Read `DATABASE_URL`, connect the selected backend, build the identity client, and run
the embedded migrations:

```rust
use axum_identity::{
	core::abstractions::user_account_manager::TUserAccountManager,
	IdentityBuilder, UserAccount, UserAccountManager,
};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	let url = std::env::var("DATABASE_URL")?;
	let pool = sqlx::Pool::<Db>::connect(&url).await?;
	IdentityBuilder::new(pool.clone()).migrate().await?;

	let store = SqlUserAccountStore::<Db, String>::new(pool);
	let manager = UserAccountManager::<String, _>::new(store);
	let user = UserAccount::<String>::create("alice");
	manager.create(&user).await?;

	assert!(manager.find_by_id(&user.id).await?.is_some());
	Ok(())
}
```

`Db` is selected by the enabled Cargo feature: `sqlx::Postgres`, `sqlx::MySql`, or
`sqlx::Sqlite`. The migration call is idempotent and creates all identity tables.

### PostgreSQL

```toml
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres", "bcrypt"] }
```

```rust
let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
IdentityBuilder::new(pool).migrate().await?;
```

### MySQL

```toml
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["mysql", "bcrypt"] }
```

```rust
let pool = sqlx::MySqlPool::connect(&std::env::var("DATABASE_URL")?).await?;
IdentityBuilder::new(pool).migrate().await?;
```

### SQLite

```toml
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["sqlite", "bcrypt"] }
```

```rust
let pool = sqlx::SqlitePool::connect(&std::env::var("DATABASE_URL")?).await?;
IdentityBuilder::new(pool).migrate().await?;
```

For `sqlite::memory:`, use `SqlitePoolOptions::new().max_connections(1)` because each
in-memory connection owns a separate database.

## Configuration

All options derive `serde::Deserialize` with `#[serde(default)]`, so a partial config file is fine. Option structs are `#[non_exhaustive]`; build them from `Default` and assign fields as shown below.

```rust
let mut opts = axum_identity::core::config::IdentityOptions::default();
opts.password.required_length = 12;
opts.lockout.default_lockout_secs = 600;
opts.user.require_unique_email = true;
opts.sign_in.require_confirmed_email = true;
```

| Group      | Option                           | Default                                                               |
| ---------- | -------------------------------- | --------------------------------------------------------------------- |
| `password` | `required_length`                | `8`                                                                   |
|            | `require_digit`                  | `true`                                                                |
|            | `require_lowercase`              | `true`                                                                |
|            | `require_uppercase`              | `true`                                                                |
|            | `require_non_alphanumeric`       | `true`                                                                |
| `lockout`  | `enabled`                        | `true`                                                                |
|            | `max_failed_attempts`            | `5`                                                                   |
|            | `default_lockout_secs`           | `300`                                                                 |
| `user`     | `require_unique_email`           | `true`                                                                |
|            | `allowed_user_name_characters`   | `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+` |
| `sign_in`  | `require_confirmed_email`        | `false`                                                               |
|            | `require_confirmed_phone_number` | `false`                                                               |

There is also `IdentityConfig`, `DatabaseProvider` and `IdentityIdType` at the crate root:

- `IdentityConfig::sqlite()` defaults to SQLite and `IdentityIdType::String`.
- `IdentityConfig::postgres()` defaults to PostgreSQL and `IdentityIdType::String`.
- `DatabaseProvider` variants are `Sqlite` and `Postgres`.
- `IdentityIdType` variants are `String`, `Int64` and `Uuid`.

## Custom key type

`IdentityId` is implemented for `String` and `uuid::Uuid`; these types generate ULIDs and UUIDv4s respectively. `IdentityKey` is a blanket trait for types used by `IdentityBuilder`, but `IdentityBuilder::build()` is not implemented yet.

## Custom password hasher

Implement `PasswordHasher` to provide another algorithm:

```rust
use axum_identity::PasswordHasher;

struct MyHasher;

impl PasswordHasher for MyHasher {
    fn hash_password(&self, password: &str) -> Result<String, String> {
        todo!("hash the password")
    }

    fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String> {
        todo!("verify the password")
    }
}
```

With the `bcrypt` feature, `BcryptPasswordHasher` hashes and verifies passwords using bcrypt. Bcrypt limits input to 72 bytes; validation is not otherwise imposed by this implementation.

## ASP.NET Core Identity mapping

| ASP.NET Core Identity | axum-identity                                              |
| --------------------- | ---------------------------------------------------------- |
| `IdentityUser`        | `UserAccount<TId>`                                         |
| `IdentityRole`        | `Role<TId>`                                                |
| `IdentityUserClaim`   | `UserClaim<TId>`                                           |
| `IdentityUserLogin`   | `UserLogin<TId>`                                           |
| `IdentityUserRole`    | `UserRole<TId>`                                            |
| `IdentityUserToken`   | `UserToken<TId>`                                           |
| `UserManager`         | `UserAccountManager<TId, TStore>`                          |
| `RoleManager`         | `RoleManager<TId, TStore>`                                 |
| `IdentityOptions`     | `IdentityOptions`                                          |
| `IPasswordHasher`     | `PasswordHasher`                                           |
| `IUserStore`          | `UserAccountStore<TId>` and `SqlUserAccountStore<DB, TId>` |
| `IRoleStore`          | `RoleStore<TId>` and `SqlRoleStore<DB, TId>`               |
| `IUserClaimStore`     | `UserClaimStore<TId>` and `SqlUserClaimStore<DB, TId>`     |
| `IUserLoginStore`     | `UserLoginStore<TId>` and `SqlUserLoginStore<DB, TId>`     |
| `IUserRoleStore`      | `UserRoleStore<TId>` and `SqlUserRoleStore<DB, TId>`       |
| `IUserTokenStore`     | `UserTokenStore<TId>` and `SqlUserTokenStore<DB, TId>`     |

Crate-root exports also include `IdentityManager`, `UserClaimManager`, `UserLoginManager`, `UserRoleManager`, `UserTokenManager`, `Role`, `UserAccount`, `UserClaim`, `UserLogin`, `UserRole`, `UserToken`, `IdentityError`, `BcryptPasswordHasher` and the manager/store abstraction traits named `TIdentityManager`, `TRoleManager`, `TUserAccountManager`, `TUserClaimManager`, `TUserLoginManager`, `TUserRoleManager` and `TUserTokenManager`.

## Web layer

The `web` feature enables the Axum dependency and `axum_identity::web`. The module currently has no extractor or handler implementations:

- No extractors are present under `src/web/extractors`.
- No handlers are present under `src/web/handlers`.
- `axum_identity::web::identity` re-exports `IdentityManager`.

```rust
use axum_identity::web::identity::IdentityManager;

// IdentityManager is the only public item exposed by this module today.
```

## Database setup

Backend selection is controlled only by Cargo feature flags:

```toml
# SQLite
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["sqlite", "bcrypt"] }

# PostgreSQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres", "bcrypt"] }

# MySQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["mysql", "bcrypt"] }
```

Identity migrations are embedded in the crate. Call `IdentityBuilder::new(pool).migrate().await`
or the crate-level `migrate(&pool).await`. Calling migration repeatedly is safe.

To export SQL for source-controlled migrations:

```rust
IdentityBuilder::new(pool).export_migrations("./migrations")?;
```

The identity migrator uses `_sqlx_identity_migrations`; unrelated applications' SQLx
migrations use the standard `_sqlx_migrations` table. SQLx 0.9 can also name a custom
migration table, but this SDK isolates identity migration history in the dedicated table.

For v0.1, migrations store keys as text and support the `String` key type. `Uuid` is
implemented as an identity ID, while `i64` is not currently implemented by `IdentityId`
and is not supported by these migrations.

## Architecture

```
src/
├── core/        # entities, errors, options, abstractions (traits). No framework code.
├── infra/       # sqlx stores, password hashing, IdentityBuilder, helpers
├── services/    # manager implementations and traits
├── web/         # Axum module; currently re-exports IdentityManager
└── lib.rs       # public re-exports
```

## Roadmap

- [x] Entities and error types
- [x] Identity configuration and options types
- [x] String and UUID identity ID implementations
- [x] bcrypt password hasher
- [x] SQL repositories and specialized store aliases
- [x] User, role, claim, login, role-assignment and token manager implementations
- [x] IdentityBuilder key/options pool setup (partial; `build()` is not implemented)
- [x] SQL migrations for SQLite, PostgreSQL and MySQL
- [ ] `IdentityBuilder::build()` and complete IdentityManager wiring
- [ ] Sign-in manager with lockout
- [ ] Security stamp behavior
- [ ] Email confirmation and password reset tokens
- [ ] TOTP two-factor authentication
- [ ] Axum extractors and handlers
- [ ] Cookie and JWT sessions
- [ ] Additional password hasher implementations
- [ ] Examples and integration test coverage
- [ ] CI and crates.io release

## Development

```bash
cargo check --all-features
cargo clippy --all-features -- -D warnings
cargo fmt --check
cargo test --all-features
```

Each backend should compile on its own:

```bash
cargo check --no-default-features --features sqlite
cargo check --no-default-features --features postgres
cargo check --no-default-features --features mysql
```

## Security

This project handles credentials. It is unaudited and under development; review the code before relying on it. To report a vulnerability, please open a private security advisory on GitHub rather than a public issue.

## Contributing

Issues and pull requests are welcome. Please run the commands in [Development](#development) before submitting.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

> Add the license files, or update this section to match the license you choose.

<!-- PR description: The README originally claimed MySQL migrations/backend support, i64 keys, `IdentityOptions`/`IdentityBuilder` root exports, a web extractor/handler layer, and a `build()` method; the code currently exposes a partial builder, generic SQL stores, only String/UUID `IdentityId` implementations, no migrations, and no web extractors or handlers. -->
