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

Not yet published on crates.io. Requires Rust 1.85 or newer (edition 2024).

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

Create a SQLite store and use the exported user account manager:

```rust
use axum_identity::{
    UserAccount,
    UserAccountManager,
    core::abstractions::user_account_manager::TUserAccountManager,
};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use sqlx::{Sqlite, SqlitePool};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePool::connect("sqlite::memory:").await?;

    sqlx::query(
        r#"
        CREATE TABLE user_accounts (
            id TEXT PRIMARY KEY,
            user_name TEXT,
            normalized_user_name TEXT,
            email TEXT,
            normalized_email TEXT,
            email_confirmed BOOLEAN NOT NULL,
            password_hash TEXT,
            security_stamp TEXT,
            concurrency_stamp TEXT,
            phone_number TEXT,
            phone_number_confirmed BOOLEAN NOT NULL,
            two_factor_enabled BOOLEAN NOT NULL,
            lockout_end TEXT,
            lockout_enabled BOOLEAN NOT NULL,
            access_failed_count INTEGER NOT NULL
        )
        "#,
    )
    .execute(&pool)
    .await?;

    let store = SqlUserAccountStore::<Sqlite, String>::new(pool);
    let manager = UserAccountManager::<String, _>::new(store);
    let user = UserAccount::<String>::create("alice");

    manager.create(&user).await?;
    Ok(())
}
```

This uses the default `sqlite` feature and creates the table required by `SqlUserAccountStore` before inserting a user.

`IdentityOptions` is available at `axum_identity::core::config::IdentityOptions`; it is not currently a root export. `IdentityBuilder` is available at `axum_identity::infra::identity_builder::IdentityBuilder`, and currently supports `new`, `with_key` and `with_options`, but no `build()` method.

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

The migrations directory is present but empty, and there are no migration files or migration helpers in the repository. Create your database schema before using the SQL stores.

Backend selection is controlled only by Cargo feature flags:

```toml
# SQLite (default)
axum-identity = { git = "https://github.com/meccar/axum-identity", features = ["sqlite"] }

# PostgreSQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres"] }

# MySQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["mysql"] }
```

Although a `mysql` feature exists, `DatabaseProvider` currently defines only `Sqlite` and `Postgres`; the generic SQL stores can still be instantiated with a SQLx database type supported by the enabled feature.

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
- [ ] `IdentityBuilder::build()` and complete IdentityManager wiring
- [ ] SQL migrations for SQLite, PostgreSQL and MySQL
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
