# axum-identity

Membership and authentication for [Axum](https://github.com/tokio-rs/axum), inspired by [ASP.NET Core Identity](https://learn.microsoft.com/aspnet/core/security/authentication/identity).

> **Status: early development (`0.1.0`).** The API is unstable and will change. Not yet recommended for production use.

## Why

If you come from ASP.NET Core, you know the pattern: a `UserManager`, a `RoleManager`, pluggable stores, and one options object that controls password rules and lockout. `axum-identity` brings the same model to Rust, built on `sqlx` and `axum`.

## Features

- User, role, claim, external login and token management
- Pluggable storage built on `sqlx` (SQLite, PostgreSQL, MySQL)
- Configurable user key type (`String`, `i64`, `Uuid`, or your own type)
- Password hashing behind a `PasswordHasher` trait (bcrypt included)
- ASP.NET-style `IdentityOptions`: password, lockout, user and sign-in rules
- Optional Axum integration (extractors and handlers) behind the `web` feature
- `#![forbid(unsafe_code)]`, strict Clippy lints

## Installation

```toml
[dependencies]
axum-identity = { git = "https://github.com/meccar/axum-identity" }
```

Not yet published on crates.io. Requires Rust 1.85 or newer (edition 2024).

### Feature flags

| Feature    | Default | Description                              |
|------------|---------|------------------------------------------|
| `sqlite`   | yes     | SQLite backend via `sqlx`                |
| `postgres` | no      | PostgreSQL backend via `sqlx`            |
| `mysql`    | no      | MySQL backend via `sqlx`                 |
| `bcrypt`   | yes     | `BcryptPasswordHasher`                   |
| `web`      | yes     | Axum extractors and handlers             |

Pick only what you need:

```toml
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres", "bcrypt", "web"] }
```

## Quick start

> ⚠️ The builder's `build()` step is not implemented yet. This shows the intended shape, and it will be updated as the API stabilises.

```rust
use axum_identity::{IdentityBuilder, IdentityOptions};
use sqlx::SqlitePool;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePool::connect("sqlite::memory:").await?;

    let mut options = IdentityOptions::default();
    options.password.required_length = 12;
    options.lockout.max_failed_attempts = 3;

    let builder = IdentityBuilder::new(pool)   // user key defaults to String
        // .with_key::<uuid::Uuid>()           // or choose another key type
        .with_options(options);

    // let identity = builder.build();         // coming soon
    Ok(())
}
```

## Configuration

All options have defaults that match ASP.NET Core Identity.

```rust
let mut opts = IdentityOptions::default();
opts.password.required_length = 12;
opts.lockout.default_lockout_secs = 600;
opts.user.require_unique_email = true;
opts.sign_in.require_confirmed_email = true;
```

| Group      | Option                            | Default |
|------------|-----------------------------------|---------|
| `password` | `required_length`                 | `8`     |
|            | `require_digit` / `lowercase` / `uppercase` / `non_alphanumeric` | `true` |
| `lockout`  | `enabled`                         | `true`  |
|            | `max_failed_attempts`             | `5`     |
|            | `default_lockout_secs`            | `300`   |
| `user`     | `require_unique_email`            | `true`  |
|            | `allowed_user_name_characters`    | letters, digits, `-._@+` |
| `sign_in`  | `require_confirmed_email`         | `false` |
|            | `require_confirmed_phone_number`  | `false` |

Options derive `serde::Deserialize` with `#[serde(default)]`, so a partial config file is fine. Option structs are `#[non_exhaustive]`: build them from `Default` and assign fields as shown above.

## Custom key type

Any type implementing `IdentityKey` can be used as the primary key. The trait is blanket-implemented for types that are `Clone + Debug + Display + FromStr + Eq + Send + Sync + 'static`, so `String`, `i64` and `uuid::Uuid` work out of the box.

## Custom password hasher

Implement the `PasswordHasher` trait to use another algorithm (for example Argon2id):

```rust
use axum_identity::PasswordHasher;

struct MyHasher;
// impl PasswordHasher for MyHasher { ... }
```

> Note: bcrypt truncates passwords at 72 bytes. An Argon2id hasher is planned as the recommended default.

## ASP.NET Core Identity mapping

| ASP.NET Core Identity | axum-identity                      |
|-----------------------|------------------------------------|
| `IdentityUser`        | `UserAccount`                      |
| `IdentityRole`        | `Role`                             |
| `IdentityUserClaim`   | `UserClaim`                        |
| `IdentityUserLogin`   | `UserLogin`                        |
| `IdentityUserRole`    | `UserRole`                         |
| `IdentityUserToken`   | `UserToken`                        |
| `UserManager`         | `UserAccountManager`               |
| `RoleManager`         | `RoleManager`                      |
| `IdentityOptions`     | `IdentityOptions`                  |
| `IPasswordHasher`     | `PasswordHasher`                   |
| `IUserStore` etc.     | store types in `infra::stores`     |

Also exported: `IdentityManager`, `UserClaimManager`, `UserLoginManager`, `UserRoleManager`, `UserTokenManager`.

## Architecture

```
src/
├── core/        # entities, errors, options, abstractions (traits). No framework code.
├── infra/       # sqlx stores, password hashing, helpers
├── services/    # managers (business logic)
├── web/         # Axum extractors and handlers (feature: web)
└── lib.rs       # public re-exports
```

Dependencies point inward: `web` → `services` → `infra` → `core`.

## Roadmap

- [x] Entities and error types
- [x] `IdentityOptions` and key-type abstraction
- [x] bcrypt password hasher
- [ ] `IdentityBuilder::build()` and `IdentityManager` wiring
- [ ] SQL migrations for all three backends
- [ ] Sign-in manager with lockout
- [ ] Security stamp
- [ ] Email confirmation and password reset tokens
- [ ] TOTP two-factor authentication
- [ ] Axum extractors: `CurrentUser`, role and claim requirements
- [ ] Cookie and JWT sessions
- [ ] Argon2id hasher
- [ ] Examples, integration tests, CI
- [ ] crates.io release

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
