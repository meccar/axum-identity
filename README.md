# axum-identity

Membership and authentication for [Axum](https://github.com/tokio-rs/axum), inspired by [ASP.NET Core Identity](https://learn.microsoft.com/aspnet/core/security/authentication/identity).

> **Status: early development (`0.1.0`).** The API is unstable and is not yet recommended for production use.

## Overview

`axum-identity` provides identity entities, SQLx stores, user/role/claim/login/token managers, password policy and lockout support for Rust Axum applications.

Goals:

- Mirror the ASP.NET Core Identity mental model where it is idiomatic in Rust.
- Keep domain abstractions independent of Axum.
- Support SQLite, PostgreSQL and MySQL through Cargo features.
- Support custom identity IDs, stores and password hashers.

### Differences from ASP.NET Core Identity

- Rust traits and async store methods replace `UserManager<TUser>` inheritance and DI containers.
- Types are explicit generic types rather than ASP.NET's `IServiceCollection` registration model.
- Axum extractors, cookie sessions, bearer authentication, policies and handlers are not implemented yet.
- Password reset and email/phone confirmation tokens are not implemented yet.
- Argon2id is the default password hasher. Existing bcrypt hashes remain verifiable and are upgraded after successful sign-in.

## Installation

```toml
[dependencies]
axum-identity = { git = "https://github.com/meccar/axum-identity" }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde = { version = "1", features = ["derive"] }
sqlx = { version = "0.9", features = ["runtime-tokio", "tls-rustls", "sqlite"] }
```

Published crates.io releases are not yet available. Rust 1.94+ and edition 2024 are required.

### Feature flags

| Feature    | Default | Description                                                        |
| ---------- | ------: | ------------------------------------------------------------------ |
| `sqlite`   |     yes | Enables SQLx SQLite support and embedded SQLite migrations         |
| `postgres` |      no | Enables SQLx PostgreSQL support and embedded PostgreSQL migrations |
| `mysql`    |      no | Enables SQLx MySQL support and embedded MySQL migrations           |
| `bcrypt`   |     yes | Enables `BcryptPasswordHasher`                                     |
| `web`      |     yes | Enables Axum and the `axum_identity::web` module                   |

Use exactly one database feature when possible:

```toml
# SQLite
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["sqlite", "bcrypt", "web"] }

# PostgreSQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["postgres", "bcrypt", "web"] }

# MySQL
axum-identity = { git = "https://github.com/meccar/axum-identity", default-features = false, features = ["mysql", "bcrypt", "web"] }
```

## Database setup and migrations

Call the embedded SQLx migrations after connecting:

```rust
use axum_identity::{IdentityBuilder, migrate};

let pool = sqlx::SqlitePool::connect("sqlite://identity.db").await?;
IdentityBuilder::new(pool.clone()).migrate().await?;
// Equivalent crate-level call:
migrate(&pool).await?;
```

Backend-specific migration directories are included under `migrations/sqlite`, `migrations/postgres`, and `migrations/mysql`. Export migration SQL with:

```rust
IdentityBuilder::new(pool).export_migrations("./migrations")?;
```

Identity migrations are tracked separately in `_sqlx_identity_migrations`, rather than `_sqlx_migrations`. Use either `migrate` or the exported files on a database, not both.

To upgrade an existing database, follow [docs/upgrading.md](docs/upgrading.md). Stop every old instance first.

For SQLite in-memory databases, use a shared connection pool:

```rust
let pool = sqlx::sqlite::SqlitePoolOptions::new()
    .max_connections(1)
    .connect("sqlite::memory:")
    .await?;
```

## Quick start

The following example demonstrates the currently available identity managers in an Axum application. It deliberately uses an application-provided `Authorization: Bearer <username>` check for the protected route; library cookie/session authentication is **Planned** and is not yet available.

```rust
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use axum_identity::{
    Argon2PasswordHasher, IdentityBuilder, IdentityManager, IdentityOptions,
    SignInManager, SignInResult, SqlUserAccountStore, TIdentityManager,
    TSignInManager, UserAccount,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

#[derive(Clone)]
struct AppState {
    identities: IdentityManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, Argon2PasswordHasher>,
    sign_in: SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, Argon2PasswordHasher>,
}

#[derive(Deserialize)]
struct Credentials {
    user_name: String,
    password: String,
}

#[derive(Serialize)]
struct UserView {
    id: String,
    user_name: Option<String>,
}

async fn register(
    State(state): State<AppState>,
    Json(input): Json<Credentials>,
) -> Result<Json<UserView>, axum::response::Response> {
    let mut user = UserAccount::<String>::create(input.user_name);
    state.identities.create(&mut user, &input.password).await
        .map_err(Into::into)?;
    Ok(Json(UserView {
        id: user.id,
        user_name: user.user_name,
    }))
}

async fn login(
    State(state): State<AppState>,
    Json(input): Json<Credentials>,
) -> Result<StatusCode, axum::response::Response> {
    match state.sign_in.password_sign_in(&input.user_name, &input.password, true).await
        .map_err(Into::into)?
    {
        SignInResult::Success => Ok(StatusCode::NO_CONTENT),
        SignInResult::LockedOut => Ok(StatusCode::LOCKED),
        SignInResult::NotAllowed => Ok(StatusCode::FORBIDDEN),
        SignInResult::RequiresTwoFactor => Ok(StatusCode::UNAUTHORIZED),
        SignInResult::InvalidCredentials => Ok(StatusCode::UNAUTHORIZED),
    }
}

async fn logout() -> StatusCode {
    // Applications must clear their own cookie/session here.
    StatusCode::NO_CONTENT
}

async fn protected(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UserView>, axum::response::Response> {
    let user_name = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;

    let user = state.identities.find_by_name(user_name).await
        .map_err(Into::into)?
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;

    Ok(Json(UserView { id: user.id, user_name: user.user_name }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePool::connect("sqlite://identity.db").await?;
    IdentityBuilder::new(pool.clone()).migrate().await?;

    let store = SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool);
    let account_manager = axum_identity::UserAccountManager::<String, _>::new(store.clone());
    let options = IdentityOptions::default();
    let identities = IdentityManager::with_options(
        account_manager.clone(),
        Argon2PasswordHasher::default(),
        options.clone(),
    );
    let sign_in = SignInManager::new(account_manager, Argon2PasswordHasher::default(), options);

    let app = Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/protected", get(protected))
        .with_state(AppState { identities, sign_in });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

## Configuration reference

### `IdentityOptions`

Aggregate options with `#[serde(default)]`.

| Field          | Type              | Default                  |
| -------------- | ----------------- | ------------------------ |
| `password`     | `PasswordOptions` | Default password options |
| `lockout`      | `LockoutOptions`  | Default lockout options  |
| `user`         | `UserOptions`     | Default user options     |
| `sign_in`      | `SignInOptions`   | Default sign-in options  |
| `auto_migrate` | `bool`            | `false`                  |

### `PasswordOptions`

| Option                     | Default |
| -------------------------- | ------: |
| `required_length`          |     `8` |
| `require_digit`            |  `true` |
| `require_lowercase`        |  `true` |
| `require_uppercase`        |  `true` |
| `require_non_alphanumeric` |  `true` |

### `LockoutOptions`

| Option                 | Default |
| ---------------------- | ------: |
| `enabled`              |  `true` |
| `allowed_for_new_users` | `true` |
| `max_failed_attempts`  |     `5` |
| `default_lockout_secs` |   `300` |

### `UserOptions`

| Option                         | Default                                                               |
| ------------------------------ | --------------------------------------------------------------------- |
| `require_unique_email`         | `true`                                                                |
| `allowed_user_name_characters` | `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+` |

### `SignInOptions`

| Option                           | Default |
| -------------------------------- | ------: |
| `require_confirmed_email`        | `false` |
| `require_confirmed_phone_number` | `false` |

### `IdentityConfig`

| Field               | Default                    |
| ------------------- | -------------------------- |
| `database_provider` | `DatabaseProvider::Sqlite` |
| `id_type`           | `IdentityIdType::String`   |

Constructors:

- `IdentityConfig::sqlite()`
- `IdentityConfig::postgres()`
- `IdentityConfig::mysql()`
- `IdentityConfig::with_database_provider(...)`
- `IdentityConfig::with_id_type(...)`

### Planned options

The following ASP.NET-style options are **Planned**:

- `Argon2Options`
- `TokenOptions`
- `ClaimsIdentityOptions`
- `StoreOptions`

## API reference

### `IdentityManager<TId, TStore, H>`

| Method         | Signature                                                               | Description                                     |
| -------------- | ----------------------------------------------------------------------- | ----------------------------------------------- |
| `new`          | `fn new(manager: UserAccountManager<TId,TStore>) -> Self`               | Constructs a manager with a default hasher type |
| `with_hasher`  | `fn with_hasher(manager, hasher: H) -> Self`                            | Uses a custom password hasher                   |
| `with_options` | `fn with_options(manager, hasher: H, options: IdentityOptions) -> Self` | Configures hasher and policy options            |
| `manager`      | `fn manager(&self) -> &UserAccountManager<TId,TStore>`                  | Returns the account manager                     |
| `hasher`       | `fn hasher(&self) -> &H`                                                | Returns the password hasher                     |
| `options`      | `fn options(&self) -> &IdentityOptions`                                 | Returns identity options                        |

### `TIdentityManager<TId>`

| Method                                          | Signature                                                                                         | Description                                                |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `verify_password`                               | `fn verify_password(password, hash) -> Result<bool, IdentityError<E>>`                            | Verifies a password hash                                   |
| `validate_password`                             | `fn validate_password(password) -> Result<(), IdentityError<E>>`                                  | Applies password policy                                    |
| `validate_user_name`                            | `fn validate_user_name(name) -> Result<(), IdentityError<E>>`                                     | Applies username policy                                    |
| `validate_email`                                | `fn validate_email(email) -> Result<(), IdentityError<E>>`                                        | Performs basic email validation                            |
| `normalize_user_name` / `normalize_email`       | `fn normalize...(&self, value: &str) -> String`                                                   | Uppercases and trims normalized values                     |
| `hash_password`                                 | `fn hash_password(password) -> Result<String, IdentityError<E>>`                                  | Validates and hashes a password                            |
| `create`                                        | `async fn create(&mut UserAccount<TId>, password) -> Result<(), IdentityError<E>>`                | Creates and validates a user                               |
| `check_password`                                | `fn check_password(&UserAccount<TId>, password) -> Result<bool, IdentityError<E>>`                | Checks password and lockout state                          |
| `change_password`                               | `async fn change_password(&mut UserAccount<TId>, current, new) -> Result<(), IdentityError<E>>`   | Changes an existing password                               |
| `reset_password`                                | `async fn reset_password(&mut UserAccount<TId>, token, new) -> Result<(), IdentityError<E>>`      | Matches a token to the security stamp and changes password |
| `set_password`                                  | `async fn set_password(&mut UserAccount<TId>, password) -> Result<(), IdentityError<E>>`          | Replaces or adds a password                                |
| `remove_password`                               | `async fn remove_password(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>`                 | Removes the password and updates security state            |
| `find_by_name` / `find_by_email` / `find_by_id` | `async fn find_*() -> Result<Option<UserAccount<TId>>, IdentityError<E>>`                         | Finds users by normalized name, email or ID                |
| `update` / `delete` | `async fn update/delete(...) -> Result<...>` | Updates or deletes a user. `update` returns `ConcurrencyFailure` if the user changed since it was loaded |
| `set_email` / `confirm_email`                   | `async fn set/confirm_email(...) -> Result<(), IdentityError<E>>`                                 | Changes or confirms email                                  |
| `set_phone_number` / `confirm_phone_number`     | `async fn set/confirm_phone_number(...) -> Result<(), IdentityError<E>>`                          | Changes or confirms phone number                           |
| `set_two_factor_enabled`                        | `async fn set_two_factor_enabled(&mut UserAccount<TId>, enabled) -> Result<(), IdentityError<E>>` | Stores the two-factor enabled flag                         |
| `update_security_stamp`                         | `async fn update_security_stamp(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>`           | Generates a new security stamp                             |
| `access_failed` | `async fn access_failed(&mut UserAccount<TId>) -> Result<bool, IdentityError<E>>` | Counts a failed sign-in and reports whether the user is locked out |
| `reset_access_failed_count` | `async fn reset_access_failed_count(...) -> Result<(), IdentityError<E>>` | Clears failures and the automatic lockout, never an administrator's |
| `is_locked_out`                                 | `fn is_locked_out(&UserAccount<TId>) -> bool`                                                     | Reports active lockout                                     |
| `set_lockout_enabled` | `async fn set_lockout_enabled(&mut UserAccount<TId>, enabled) -> Result<(), IdentityError<E>>` | Chooses whether failures can lock the user out |
| `set_lockout_end` | `async fn set_lockout_end(&mut UserAccount<TId>, Option<i64>) -> Result<(), IdentityError<E>>` | Administrator's lockout, in Unix seconds; `None` lifts every lockout |

Available methods: `has_password`, `add_password`, and `set_user_name`.

Planned methods: `generate_password_reset_token`, secure confirmation/change tokens, dedicated access-failed count getter, and full external 2FA methods.

### `SignInManager<TId, TStore, H>`

| Method             | Signature                                                           | Description                             |
| ------------------ | ------------------------------------------------------------------- | --------------------------------------- |
| `new`              | `fn new(user_manager, hasher: H, options: IdentityOptions) -> Self` | Constructs a sign-in manager            |
| `identity_manager` | `fn identity_manager(&self) -> &IdentityManager<...>`               | Returns the underlying identity manager |
| `authenticate` | `async fn authenticate(name, password, lockout_on_failure) -> Result<SignInAttempt<TId>, IdentityError<E>>` | Like `password_sign_in`, and returns the verified user for the session |
| `validate_security_stamp` | `async fn validate_security_stamp(&TId, stamp) -> Result<Option<UserAccount<TId>>, IdentityError<E>>` | Returns the user if a session with this stamp is still valid |

### `TSignInManager<TId>`

| Method             | Signature                                                                                                 | Description                                       |
| ------------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `password_sign_in` | `async fn password_sign_in(name, password, lockout_on_failure) -> Result<SignInResult, IdentityError<E>>` | Performs password sign-in policy checks           |
| `sign_in`          | `async fn sign_in(&UserAccount<TId>, persistent) -> Result<SignInResult, IdentityError<E>>`               | Evaluates whether direct sign-in is allowed       |
| `can_sign_in`      | `fn can_sign_in(&UserAccount<TId>) -> Result<bool, IdentityError<E>>`                                     | Applies configured email/phone confirmation rules |

Planned: cookie or session issuance, `sign_out`, refresh sign-in, 2FA sign-in variants, external login sign-in, remembered 2FA client behavior.

### `SignInResult`

`Success`, `NotAllowed`, `LockedOut`, `RequiresTwoFactor`, and `InvalidCredentials`.

### `RoleManager<TId, TStore>` / `TRoleManager<TId>`

| Method          | Signature                                                     | Description                           |
| --------------- | ------------------------------------------------------------- | ------------------------------------- |
| `new` / `store` | `fn new(store)`, `fn store(&self) -> &TStore`                 | Constructs and exposes the role store |
| `find_by_id`    | `async fn find_by_id(&TId) -> Result<Option<Role<TId>>, E>`   | Finds a role by ID                    |
| `find_by_name`  | `async fn find_by_name(name) -> Result<Option<Role<TId>>, E>` | Finds a normalized role name          |
| `create`        | `async fn create(&Role<TId>) -> Result<(), E>`                | Creates a role                        |
| `update`        | `async fn update(&Role<TId>) -> Result<(), E>`                | Updates a role                        |
| `delete`        | `async fn delete(&TId) -> Result<bool, E>`                    | Deletes a role                        |

Planned: `role_exists`, role claim add/remove/get.

### `UserAccountManager<TId, TStore>` / `TUserAccountManager<TId>`

| Method                         | Signature                                                              | Description                           |
| ------------------------------ | ---------------------------------------------------------------------- | ------------------------------------- |
| `new` / `store`                | `fn new(store)`, `fn store(&self) -> &TStore`                          | Constructs and exposes the user store |
| `find_by_id`                   | `async fn find_by_id(&TId) -> Result<Option<UserAccount<TId>>, E>`     | Finds a user                          |
| `find_by_email`                | `async fn find_by_email(email) -> Result<Option<UserAccount<TId>>, E>` | Finds a user by email                 |
| `create` / `update` / `delete` | `async fn create/update/delete(...) -> Result<...>`                    | Performs basic user persistence       |

### `UserClaimManager<TId, TStore>` / `TUserClaimManager<TId>`

| Method          | Signature                                                     | Description                   |
| --------------- | ------------------------------------------------------------- | ----------------------------- |
| `add_claim`     | `async fn add_claim(&UserClaim<TId>) -> Result<(), E>`        | Adds a claim                  |
| `get_claims`    | `async fn get_claims(&TId) -> Result<Vec<UserClaim<TId>>, E>` | Gets claims for a user        |
| `remove_claim`  | `async fn remove_claim(&TId) -> Result<bool, E>`              | Removes a claim by claim ID   |
| `remove_claims` | `async fn remove_claims(&TId) -> Result<usize, E>`            | Removes all claims for a user |

Planned: add multiple, replace, remove by type/value and users-for-claim.

### `UserLoginManager<TId, TStore>` / `TUserLoginManager<TId>`

| Method          | Signature                                                                    | Description                  |
| --------------- | ---------------------------------------------------------------------------- | ---------------------------- |
| `add_login`     | `async fn add_login(&UserLogin<TId>) -> Result<(), E>`                       | Associates an external login |
| `remove_login`  | `async fn remove_login(provider, key) -> Result<bool, E>`                    | Removes an external login    |
| `get_logins`    | `async fn get_logins(&TId) -> Result<Vec<UserLogin<TId>>, E>`                | Gets external logins         |
| `find_by_login` | `async fn find_by_login(provider, key) -> Result<Option<UserLogin<TId>>, E>` | Finds a login association    |

Planned: OAuth/OIDC provider callback, external-login sign-in, and login linking workflows.

### `UserRoleManager<TId, TStore>` / `TUserRoleManager<TId>`

| Method               | Signature                                                            | Description                       |
| -------------------- | -------------------------------------------------------------------- | --------------------------------- |
| `add_to_role`        | `async fn add_to_role(&UserRole<TId>) -> Result<(), E>`              | Creates a user-role assignment    |
| `remove_from_role`   | `async fn remove_from_role(user_id, role_id) -> Result<bool, E>`     | Removes a user-role assignment    |
| `get_roles_for_user` | `async fn get_roles_for_user(&TId) -> Result<Vec<UserRole<TId>>, E>` | Lists role assignments for a user |
| `get_users_in_role`  | `async fn get_users_in_role(&TId) -> Result<Vec<UserRole<TId>>, E>`  | Lists assignments in a role       |

Planned: role-name convenience methods, `is_in_role`, and batch add/remove.

### `UserTokenManager<TId, TStore>` / `TUserTokenManager<TId>`

| Method          | Signature                                                                          | Description                   |
| --------------- | ---------------------------------------------------------------------------------- | ----------------------------- |
| `set_token`     | `async fn set_token(&UserToken<TId>) -> Result<(), E>`                             | Stores a named token          |
| `get_token`     | `async fn get_token(user_id, provider, name) -> Result<Option<UserToken<TId>>, E>` | Gets a named token            |
| `remove_token`  | `async fn remove_token(user_id, provider, name) -> Result<bool, E>`                | Removes a named token         |
| `remove_tokens` | `async fn remove_tokens(&TId) -> Result<usize, E>`                                 | Removes all tokens for a user |

### Store traits

| Trait                   | Implemented methods                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `Entity`                | `id(&self) -> &Id`                                                                                                  |
| `Repository<E>`         | `find_by_id`, `create`, `update`, `delete`, `bulk_create`, `bulk_upsert`, `bulk_update`, `bulk_delete`, `find_page` |
| `UserAccountStore<TId>` | `Repository` methods plus `find_by_email`, `find_by_name`                                                           |
| `RoleStore<TId>`        | `Repository` methods plus `find_by_name`                                                                            |
| `UserClaimStore<TId>`   | `add_claim`, `get_claims`, `remove_claim`, `remove_claims`                                                          |
| `UserLoginStore<TId>`   | `add_login`, `remove_login`, `get_logins`, `find_by_login`                                                          |
| `UserRoleStore<TId>`    | `add_to_role`, `remove_from_role`, `get_roles_for_user`, `get_users_in_role`                                        |
| `UserTokenStore<TId>`   | `set_token`, `get_token`, `remove_token`, `remove_tokens`                                                           |

ASP.NET-style separate password, email, phone, lockout, 2FA, security-stamp and role-claim store traits are **Planned**.

### `PasswordHasher`

```rust
pub trait PasswordHasher: Send + Sync {
    fn hash_password(&self, password: &str) -> Result<String, String>;
    fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String>;
}
```

Available: `PasswordVerificationResult` has `Failed`, `Success`, and `SuccessRehashNeeded`. `Argon2PasswordHasher` is the default implementation and verifies legacy bcrypt hashes as `SuccessRehashNeeded`.

## Extending

### Implement a custom store

Implement the narrow store trait for the entity you need, and propagate a concrete error type implementing `std::error::Error + Send + Sync + 'static`:

```rust
use axum_identity::UserAccount;
use axum_identity::core::abstractions::identity_id::IdentityId;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::user_account_store::{
    FailedAccess, SignInCompletion, UserAccountStore,
};

struct MyUserStore;

impl<TId: IdentityId> Repository<UserAccount<TId>> for MyUserStore {
    type Error = std::io::Error;

    async fn find_by_id(&self, _id: &TId) -> Result<Option<UserAccount<TId>>, Self::Error> {
        todo!("planned custom-store example")
    }

    async fn create(&self, _entity: &UserAccount<TId>) -> Result<(), Self::Error> {
        todo!("planned custom-store example")
    }

    async fn update(&self, _entity: &UserAccount<TId>) -> Result<(), Self::Error> {
        todo!("planned custom-store example")
    }

    async fn delete(&self, _id: &TId) -> Result<bool, Self::Error> {
        todo!("planned custom-store example")
    }

    async fn bulk_create(&self, _entities: &[UserAccount<TId>]) -> Result<u64, Self::Error> { todo!() }
    async fn bulk_upsert(&self, _entities: &[UserAccount<TId>], _conflict_columns: &[&str]) -> Result<u64, Self::Error> { todo!() }
    async fn bulk_update(&self, _entities: &[UserAccount<TId>]) -> Result<u64, Self::Error> { todo!() }
    async fn bulk_delete(&self, _ids: &[TId]) -> Result<u64, Self::Error> { todo!() }
    async fn find_page(&self, _request: &axum_identity::core::abstractions::internal::PageRequest) -> Result<axum_identity::core::abstractions::internal::Page<UserAccount<TId>>, Self::Error> { todo!() }
}

impl<TId: IdentityId> UserAccountStore<TId> for MyUserStore {
    async fn find_by_email(&self, _email: &str) -> Result<Option<UserAccount<TId>>, std::io::Error> { todo!() }
    async fn find_by_name(&self, _name: &str) -> Result<Option<UserAccount<TId>>, std::io::Error> { todo!() }
    // Each of these must check and write in one atomic step. Their documentation says what.
    async fn update_if_unchanged(&self, _user: &UserAccount<TId>, _expected_stamp: Option<&str>) -> Result<bool, std::io::Error> { todo!() }
    async fn record_failed_access(&self, _user_id: &TId, _failure: FailedAccess) -> Result<(), std::io::Error> { todo!() }
    async fn reset_failed_access(&self, _user_id: &TId) -> Result<bool, std::io::Error> { todo!() }
    async fn set_lockout_end(&self, _user_id: &TId, _lockout_end: Option<i64>) -> Result<bool, std::io::Error> { todo!() }
    async fn upgrade_password_hash(&self, _verified: &UserAccount<TId>, _password_hash: &str) -> Result<bool, std::io::Error> { todo!() }
    async fn complete_sign_in(&self, _verified: &UserAccount<TId>, _completion: SignInCompletion) -> Result<bool, std::io::Error> { todo!() }
}
```

A custom store can implement `Repository` plus the specialized store trait. Production implementations should enforce normalized lookup indexes and transaction semantics.

### Implement a custom password hasher

```rust
use axum_identity::PasswordHasher;

#[derive(Debug, Clone, Default)]
struct MyPasswordHasher;

impl PasswordHasher for MyPasswordHasher {
    fn hash_password(&self, password: &str) -> Result<String, String> {
        // Return a PHC or otherwise versioned password-hash string.
        todo!("implement secure hashing")
    }

    fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String> {
        todo!("implement constant-time verification")
    }
}
```

Never expose plaintext passwords or hash values through logs or errors. Argon2id migration behavior is **Planned**.

### Implement a custom user type

The current entity is `UserAccount<TId>`. Custom types are supported through `IdentityId` and store traits, but a fully generic ASP.NET-style custom `TUser` API is **Planned**.

For a custom key, implement `IdentityId`:

```rust
use axum_identity::IdentityId;

#[derive(Clone, Debug, Display, ...)]
struct MyId(/* fields */);

impl IdentityId for MyId {
    fn generate() -> Self {
        // Generate a collision-resistant application ID.
        todo!()
    }
}
```

For a correct implementation, also implement `Serialize`, `DeserializeOwned`, `PartialEq`, `Eq`, `Hash`, `Send`, `Sync`, `Unpin`, `Display`, `Debug`, `Clone`, and `'static`.

## Data model

The migrations create:

- `user_accounts`: user identity, password hash, confirmation, security stamp, lockout and 2FA fields
- `roles`: role name and normalization fields
- `user_roles`: composite user/role association
- `user_claims`: user claim type/value rows
- `user_logins`: provider/key/login association
- `user_tokens`: provider/name/value token rows

The entities expose matching Rust fields:

- `UserAccount<TId>`
- `Role<TId>`
- `UserRole<TId>`
- `UserClaim<TId>`
- `UserLogin<TId>`
- `UserToken<TId>`

Role claims and ASP.NET EF-style `AspNet*` table names are not implemented.

## Security notes

- Passwords are hashed using `Argon2PasswordHasher` by default.
- Existing bcrypt hashes verify successfully and receive `SuccessRehashNeeded`; successful sign-in automatically replaces the hash with Argon2id.
- Configure Argon2id memory, iterations, parallelism, salt length and hash length through `Argon2Options`.
- Never log plaintext passwords or password hashes.
- Lockout is on for users created with `IdentityManager::create`: 5 failures lock the account for 5 minutes. Anyone who knows a user name can cause this, so also limit sign-ins by IP address. See [the security model](docs/security-model.md) for the trade-off.
- Store the `security_stamp` of the user returned by `authenticate` in the session, and check it with `validate_security_stamp` on each request. Otherwise a session outlives a password change.
- Password-reset tokens are not currently cryptographically secure token providers. The current `reset_password` API compares the supplied token with the security stamp; it is **not** a substitute for expiring signed reset tokens.
- Security stamps are generated on account creation and updated on password changes/removal.
- Email/phone confirmation options can prevent sign-in through `SignInOptions`; confirmation fields are persisted but secure confirmation/change token providers are **Planned**.

## Roadmap

- [x] Core user CRUD and password-policy operations
- [x] bcrypt password hashing
- [x] SQLx repositories and SQLite/PostgreSQL/MySQL migrations
- [x] User, role, claim, login, role-assignment and token entities
- [x] Role CRUD and basic role membership storage
- [x] Lockout fields and basic sign-in lockout behavior
- [x] Argon2id password hashing with bcrypt verification compatibility
- [ ] Complete username/password existence/add-password APIs — essential for v0.1
- [ ] Complete role-name membership convenience methods — essential for v0.1
- [ ] Complete claim replace/batch/users-for-claim APIs — essential for v0.1
- [ ] Secure, expiring password/email/phone token providers — essential for v0.1
- [ ] Complete email and phone confirmation/change flows — essential for v0.1
- [ ] Cookie/session sign-in, sign-out, refresh and security-stamp validation — essential for v0.1
- [ ] Axum authentication extractors and protected-route middleware — essential for v0.1
- [ ] Bearer authentication and role/claim policy guards — essential for v0.1
- [ ] External login provider callback flows — post-v0.1
- [ ] Authenticator, TOTP and recovery-code two-factor flows — post-v0.1
- [ ] Role-claim entity, store and manager — post-v0.1
- [ ] Separate validator, normalizer, confirmation and error-describer services — post-v0.1
- [ ] Token, claims identity and store options — post-v0.1
- [ ] `IdentityBuilder::build()` and complete Axum service registration — under investigation

## Development

```bash
cargo fmt --all
cargo check --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --all-features
```

Check backend configurations separately:

```bash
cargo check --no-default-features --features sqlite
cargo check --no-default-features --features postgres
cargo check --no-default-features --features mysql
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
