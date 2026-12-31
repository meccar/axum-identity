# axum-identity

Membership and authentication for [Axum](https://github.com/tokio-rs/axum), inspired by [ASP.NET Core Identity](https://learn.microsoft.com/aspnet/core/security/authentication/identity).

> **Status: release candidate (`0.1.0-rc.1`). Not for production.** Nobody from outside has reviewed its security yet, and all reviews so far were made by AI agents. It is meant for one instance of an application: rate limits are not shared. The API may still change before `0.1.0`. What is tested and what is open: [release decision](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md).

## Overview

`axum-identity` provides identity entities, SQLx stores, user/role/claim/login/token managers, password policy, lockout, password reset, email and phone confirmation, two-factor sign-in, sessions and route protection for Rust Axum applications.

Goals:

- Mirror the ASP.NET Core Identity mental model where it is idiomatic in Rust.
- Keep domain abstractions independent of Axum.
- Support SQLite, PostgreSQL and MySQL through Cargo features.
- Support custom identity IDs, stores and password hashers.

### Differences from ASP.NET Core Identity

- Rust traits and async store methods replace `UserManager<TUser>` inheritance and DI containers.
- Types are explicit generic types rather than ASP.NET's `IServiceCollection` registration model.
- Sessions are random tokens in the database, sent as `Authorization: Bearer` or in a cookie. There are no ready-made endpoints.
- The second factor is an authenticator app or a recovery code. There are no codes by mail or SMS, and hosts cannot add a kind of their own.
- Argon2id is the default password hasher. With the feature `bcrypt`, existing bcrypt hashes remain verifiable and are upgraded after successful sign-in.

## Installation

```toml
[dependencies]
axum-identity = "=0.1.0-rc.1"
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde = { version = "1", features = ["derive"] }
sqlx = { version = "0.9", features = ["runtime-tokio", "tls-rustls", "sqlite"] }
```

Name the exact version, because Cargo does not choose a release candidate for `"0.1"`, and the next one may change the API. SQLx has to be 0.9, because its types are part of the API. Rust 1.94 or newer is required.

This is for SQLite. **For PostgreSQL or MySQL, turn the default features off**, as shown below, and give `sqlx` the same database feature.

### Feature flags

| Feature    | Default | Description                                                        |
| ---------- | ------: | ------------------------------------------------------------------ |
| `sqlite`   |     yes | Enables SQLx SQLite support and embedded SQLite migrations         |
| `postgres` |      no | Enables SQLx PostgreSQL support and embedded PostgreSQL migrations |
| `mysql`    |      no | Enables SQLx MySQL support and embedded MySQL migrations           |
| `bcrypt`   |     yes | Enables `BcryptPasswordHasher`                                     |
| `web`      |     yes | Enables Axum and `axum_identity::web`: middleware, extractors, error responses |
| `mfa`      |      no | Enables `TwoFactorManager`: authenticator apps and recovery codes  |

Use one database feature. The defaults include `sqlite`, which compiles SQLite from C and can collide with another crate that does the same.

```toml
# SQLite
axum-identity = { version = "=0.1.0-rc.1", default-features = false, features = ["sqlite", "bcrypt", "web"] }

# PostgreSQL
axum-identity = { version = "=0.1.0-rc.1", default-features = false, features = ["postgres", "bcrypt", "web"] }

# MySQL
axum-identity = { version = "=0.1.0-rc.1", default-features = false, features = ["mysql", "bcrypt", "web"] }
```

## Database setup and migrations

Call the embedded SQLx migrations after connecting:

```rust,no_run
async fn connect() -> Result<sqlx::SqlitePool, Box<dyn std::error::Error>> {
    let pool = sqlx::SqlitePool::connect("sqlite://identity.db?mode=rwc").await?;
    axum_identity::migrate(&pool).await?;
    Ok(pool)
}
```

Backend-specific migration directories are included under `migrations/sqlite`, `migrations/postgres`, and `migrations/mysql`. Export migration SQL with:

```rust,no_run
fn export(pool: sqlx::SqlitePool) -> Result<(), Box<dyn std::error::Error>> {
    axum_identity::IdentityBuilder::new(pool).export_migrations("./migrations")?;
    Ok(())
}
```

Identity migrations are tracked separately in `_sqlx_identity_migrations`, rather than `_sqlx_migrations`. Use either `migrate` or the exported files on a database, not both.

To upgrade an existing database, follow [the upgrade guide](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/upgrading.md). Stop every old instance first.

For an in-memory SQLite database, keep one connection open, because each connection gets a database of its own:

```rust
async fn in_memory() -> Result<sqlx::SqlitePool, sqlx::Error> {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect("sqlite::memory:")
        .await
}
```

## Quick start

Register, sign in, call a protected route and sign out. For a complete program with password change, password reset and an administrators' route, see [`examples/axum_auth.rs`](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/examples/axum_auth.rs), which a test runs from start to end.

```rust,no_run
use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_identity::SqlUserAccountStore;
use axum_identity::web::auth::{AuthenticatedUser, BearerToken, authenticate};
use axum_identity::{
    Argon2PasswordHasher, IdentityError, IdentityOptions, SignInManager, SignInResult,
    TIdentityManager, UserAccount, UserAccountManager, UserProfile,
};
use serde::Deserialize;

type SignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;
type Error = IdentityError<sqlx::Error>;

#[derive(Deserialize)]
struct Credentials {
    user_name: String,
    password: String,
}

async fn register(
    State(sign_in): State<SignIn>,
    Json(input): Json<Credentials>,
) -> Result<Json<UserProfile<String>>, Error> {
    let mut user = UserAccount::<String>::create(input.user_name);
    // Applies the user name and password rules, and stores an Argon2id hash.
    let users = sign_in.identity_manager();
    users.create(&mut user, &input.password).await?;
    Ok(Json(UserProfile::from(&user)))
}

async fn login(
    State(sign_in): State<SignIn>,
    Json(input): Json<Credentials>,
) -> Result<Response, Error> {
    let attempt = sign_in
        .authenticate(&input.user_name, &input.password, true)
        .await?;
    match (attempt.result, attempt.user) {
        (SignInResult::Success, Some(user)) => {
            // A random token. Only its hash is stored, so this is the one chance to send it.
            let token = sign_in.create_session(&user).await?;
            Ok(token.expose().to_owned().into_response())
        }
        // This includes `RequiresTwoFactor`, which is not a completed sign-in.
        _ => Ok((StatusCode::UNAUTHORIZED, "sign-in failed").into_response()),
    }
}

async fn logout(
    State(sign_in): State<SignIn>,
    BearerToken(token): BearerToken,
) -> Result<StatusCode, Error> {
    let ended = sign_in.revoke_session(token.expose()).await?;
    // `false`: it was over already, or somebody goes on with it under another token.
    Ok(if ended { StatusCode::NO_CONTENT } else { StatusCode::UNAUTHORIZED })
}

/// Protected by the extractor: without a valid session the answer is 401.
async fn protected(AuthenticatedUser(user): AuthenticatedUser) -> String {
    format!("signed in as {}", user.id())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::SqlitePool::connect("sqlite://identity.db?mode=rwc").await?;
    axum_identity::migrate(&pool).await?;

    let sign_in: SignIn = SignInManager::new(
        UserAccountManager::new(SqlUserAccountStore::new(pool)),
        Argon2PasswordHasher::default(),
        IdentityOptions::default(),
    );
    let app = Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/protected", get(protected))
        .layer(from_fn_with_state(sign_in.clone(), authenticate::<SignIn>))
        .with_state(sign_in);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

Call the protected route with the token from `/login`, as `Authorization: Bearer <token>`. A user name or ID is not accepted.

## Sessions, routes and password reset

### Protecting routes

`authenticate` checks the token and lets every request through, so public routes keep working. These protect a route:

| Use | For | Refuses with |
| --- | --- | --- |
| `AuthenticatedUser` as an argument | Any signed-in user | 401 |
| `Option<AuthenticatedUser>` | A public page that greets the user | - |
| `authorize` with a `Policy` | Roles, claims, or your own rule | 401 signed out, 403 not allowed |

```rust
use axum::{Router, middleware::from_fn_with_state, routing::get};
use axum_identity::Policy;
use axum_identity::web::auth::authorize;

fn admin_routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    let policy = Policy::role("admin").and(Policy::claim("department", "it"));
    Router::new()
        .route("/admin", get(|| async { "for administrators in IT" }))
        .route_layer(from_fn_with_state(policy, authorize::<String>))
}
```

Merge such a router before you add the `authenticate` layer. If you forget that layer, every protected route answers 401.

Role names match whatever their case: `admin` and `Admin` are one role. Claims must match exactly. Both are read from the database on each request, so a removed role takes effect at once. Keep them to a few dozen for each user, because every request reads them all. A policy sees only the user. **Whether a record belongs to that user is for your handler to check**: compare `user.id()` with the owner.

### What ends a session

| Automatically | When you call |
| --- | --- |
| After `token.session_lifetime_secs` (8 hours), however active the user is, and after `token.session_idle_secs` without use, if you set it | `revoke_session(token)`: sign out here |
| A new, reset or removed password | `revoke_sessions(&user_id)`: sign out everywhere |
| A changed user name, email address or phone number | `update_security_stamp(&mut user)`: also ends pending resets and confirmations |
| An administrator's lockout, also after it is lifted | |
| Deleting the user | |
| The fifth wrong password in `confirm_password`, `change_password`, `confirm_identity`, `begin_enrollment`, `change_email` or `generate_email_change_token`, or the fifth wrong first code of a new authenticator | |
| Two-factor turned on or off, or another authenticator: every other session | |

**If `revoke_sessions` returns an error, sessions may still be valid.** Do not tell the user that they are signed out, and call it again. Leave the isolation level of the database as it is: on MySQL with `READ COMMITTED`, `revoke_sessions` can miss a session that gets a new token at that moment, without an error, and stricter levels on PostgreSQL make it fail more often.

**After a theft**, a new password ends every other session, but recovery codes stay valid. With two-factor on, let the user make new ones with `regenerate_recovery_codes`: the thief may have made some.

An automatic lockout after failed sign-ins does not end sessions, because strangers can cause one.

### Details of a session, and asking for the password again

Start a session with `create_session_with(&user, SessionStart::new([AuthMethod::Password]))` to record when and how the user signed in. `Principal::session()` shows it. With `create_session`, both are unknown.

| Call | Effect |
| --- | --- |
| `sign_in.confirm_password(token, password)` | Before something sensitive. The session then says that the user has just proved who they are with a password |
| `sign_in.change_password(token, current, new)` | Changes the password and ends every other session |

Both return a new token, and the old one stops working.

Some changes need a **fresh proof**: the user has signed in, or called `confirm_password`, in the last 5 minutes (`token.fresh_proof_secs`). Otherwise the answer is `ProofRequired`, a 403. With two-factor on, the proof must include the second factor: ask with [`confirm_identity`](#two-factor-sign-in). For something sensitive of your own, call `find_recently_authenticated_user(token)`, or put `Policy::recently_authenticated(limit)` on the route.

**A fresh proof does not show that the caller knows the password.** Someone who steals a session shortly after the sign-in has one too. So whatever could take the account over needs the current password in the call as well: `begin_enrollment`, `change_email` and `generate_email_change_token` ask for both. Do the same in your own code before `set_user_name` or `set_email`. An account without a password is refused with `PasswordMismatch`.

**With two-factor on, `change_password` needs such a proof too.** Without it, the current password is enough.

To change the email address, let the user prove the new one first. Until then, the old address stays the one that can reset the password:

```rust
use axum_identity::SqlUserAccountStore;
use axum_identity::{IdentityError, SecretToken, SignInManager};

type SignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;

/// Needs a fresh proof and the current password. Send the token to `email`, in a link such as
/// `/confirm#email=…&token=…`. It works only while this session lasts.
async fn ask(
    sign_in: &SignIn,
    session: &str,
    password: &str,
    email: &str,
) -> Result<SecretToken, IdentityError<sqlx::Error>> {
    sign_in.generate_email_change_token(session, password, email).await
}

/// With a session of the same user, on whatever device. Show the address and ask before this.
/// Returns the session's new token, and every other session ends.
async fn confirm(
    sign_in: &SignIn,
    session: &str,
    email: &str,
    token: &str,
) -> Result<SecretToken, IdentityError<sqlx::Error>> {
    sign_in.confirm_email_change(session, email, token).await
}
```

**The page behind the link must show the address and ask**, and only then call `confirm_email_change`. The link can come from someone who has stolen a session. The token is tied to the session that asked for it: once that has ended, also by signing out, the user asks again.

`change_email(token, password, address)` changes it at once, unconfirmed. Both ways need a fresh proof and the current password, because whoever holds the address can reset the password: a stolen session alone must not move it. A mistyped address can then reset the password. With `sign_in.require_confirmed_email` on, it answers `NotAllowed`. Limit both ways by user ID (`LimitedAction::EmailChange`), because `DuplicateEmail` tells who has an account, and tell the old address about the change.

`Principal::email_confirmed()` tells whether the address was proved. Decide nothing by one that was not.

`sign_in.list_sessions(&user_id)` shows where the user is signed in, and `revoke_session_by_id(&user_id, id)` ends one of these. Pass the ID of the signed-in user. It is also the safer way to sign out: `revoke_session(token)` returns `false`, and ends nothing, if someone has given the session another token. **Do not report that as a successful sign-out**: tell the user to sign in again and to end the sessions they do not know.

**Before you end another session, ask for the current password** with `confirm_password`, and with two-factor on for a code as well, with `confirm_identity`. Both count wrong attempts and return a new token for this session. `revoke_session_by_id` and `revoke_sessions` check nothing themselves: without that, someone with a stolen session can end each new one of the owner, who then never gets to change the password. Signing out needs no password.

### Browser sessions

`authenticate_with` reads the token from a cookie, which scripts cannot read, and answers 403 to requests from other sites:

```rust
use axum::{Router, middleware::from_fn_with_state};
use axum_identity::SessionAuthenticator;
use axum_identity::web::auth::{SessionTransport, authenticate_with};
use axum_identity::web::csrf::CookieSessions;

fn protect<M: SessionAuthenticator>(routes: Router, sign_in: M) -> Router {
    // The address that the browser shows.
    let browsers = CookieSessions::new("https://app.example.com").expect("a valid origin");
    routes.layer(from_fn_with_state(
        (sign_in, SessionTransport::Cookie(browsers)),
        authenticate_with::<M>,
    ))
}
```

- **Put the sign-in route inside this layer too.** Another site could otherwise sign your user in to someone else's account.
- At sign-in, return `(browsers.cookie().cookie(&token), body)`, and at sign-out, once the session has ended, `browsers.cookie().removal()`. After every call that returns a new token, such as `change_password`, `confirm_password` and `confirm_email_change`, set the cookie again. For a user who wanted to stay signed in, make it persistent again. **Do all queries for that before the call:** if one fails afterwards, the browser never gets the new token, or the user the new recovery codes. The example shows how.
- The extractor `SessionToken` gives the token, wherever it came from.
- "Stay signed in" is `SessionStart::new(…).persistent(true)` together with `.persistent(lifetime)` on the cookie.
- Never change anything in a `GET` handler: those are not checked.
- `trust_origin` adds another origin, `require_csrf_token` a second layer (put a `DefaultBodyLimit` outside, since the form is read to find the token), and `SessionTransport::Both` accepts `Authorization: Bearer` as well.
- Requests that are not a plain `GET`, `HEAD` or `OPTIONS` need an `Origin` or `Sec-Fetch-Site` header, which browsers send. For other clients without a `Bearer` token, there is `allow_clients_without_origin`. Such a request cannot get a session cookie, but it can get other cookies that you set.
- Run middleware that changes the method of a request (`_method`) before this layer, or not at all, and never allow the `Authorization` header in CORS for origins that you do not trust.

[`examples/browser_app.rs`](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/examples/browser_app.rs) is a small application with a page: `cargo run --example browser_app --features mfa`.

### Two-factor sign-in

With the feature `mfa`, users can add an authenticator app (TOTP). They also get ten recovery codes, in case they lose it. Create one `TwoFactorManager` when the application starts:

```rust
use axum_identity::SqlUserAccountStore;
use axum_identity::{IdentityError, SecondFactor, SecretKeyError, SecretKeys, SecretToken};
use axum_identity::{SignInManager, SignInResult, TwoFactorManager};

type Users = SqlUserAccountStore<sqlx::Sqlite, String>;
type TwoFactor = TwoFactorManager<String, Users, SecretKeys>;

/// `key` is 32 random bytes, for example from `SecretKeys::generate_key`.
fn two_factor(
    sign_in: &SignInManager<String, Users>,
    key: &[u8; 32],
) -> Result<TwoFactor, SecretKeyError> {
    let keys = SecretKeys::new("2027", key)?;
    Ok(TwoFactorManager::new(sign_in.clone(), keys, "My App"))
}

/// The first step. Give the client the token of the challenge, not a session.
async fn password(
    sign_in: &SignInManager<String, Users>,
    two_factor: &TwoFactor,
    name: &str,
    password: &str,
) -> Result<Option<SecretToken>, IdentityError<sqlx::Error>> {
    let attempt = sign_in.authenticate(name, password, true).await?;
    match (attempt.result, attempt.needs_second_factor) {
        (SignInResult::RequiresTwoFactor, Some(user)) => {
            two_factor.start_challenge(&user).await.map(Some)
        }
        // `Success`: this user has no second factor, so call `create_session_with`.
        _ => Ok(None),
    }
}

/// The second step: the session, or `None` for a wrong code.
async fn code(
    two_factor: &TwoFactor,
    challenge: &str,
    code: &str,
) -> Result<Option<SecretToken>, IdentityError<sqlx::Error>> {
    let factor = SecondFactor::Code(code);
    let attempt = two_factor.complete_sign_in(challenge, factor, false).await?;
    Ok(attempt.session)
}
```

**The key encrypts the secrets of all authenticators.** Load it from a secret store, never from the database, and back it up separately. Without it, users need their recovery codes. To replace it, put the new one first and keep the old one with `with_old_key`. For a key service, implement `SecretProtector`.

| The user wants to | Call | Needs |
| --- | --- | --- |
| Set up an authenticator | `begin_enrollment(token, password, None)`: show the secret, and the link as a QR code. Then `confirm_enrollment(token, code)`: show the recovery codes | A recent proof and the current password |
| Change to another device | The same, with a code from the old one or a recovery code instead of `None` | The same, and a code |
| Get new recovery codes | `regenerate_recovery_codes(token, code)` | A recent proof and a code |
| Turn it off | `disable(token, factor)` | The same |
| Do something sensitive | `confirm_identity(token, password, factor)`, before for example `change_password` or `generate_email_change_token`. A recovery code works too | |

- A recent proof is a sign-in or `confirm_password` from the last 5 minutes. Otherwise the answer is `ProofRequired`. It does not replace the password where that is asked for: see [above](#details-of-a-session-and-asking-for-the-password-again).
- A code works once, so nobody can use the one from the sign-in again. For the next action, the user waits for the next code.
- `confirm_enrollment`, `disable` and `confirm_identity` return a new session token. The first two end all other sessions.
- Five wrong codes in a row start a pause of 15 minutes, and 100 within 30 days disable the authenticator. Recovery codes still work. `TwoFactorAttempt::failure` has the reason, for logs and for a message to the user, but not for the answer.
- During a pause, and once it is disabled, the authenticator's right codes are refused too, with `InvalidCode`. Someone who knows the password can cause that. So where you ask for a code, **offer a recovery code and a password reset by mail as well**, and look at `status(&user_id)`. Otherwise the owner cannot replace the password that has leaked.
- If a user has lost everything, an administrator who has made sure who is asking calls `IdentityManager::disable_two_factor_without_proof`.
- For browsers, keep the challenge in a cookie of its own, as the example does.

### Rate limits

`InMemoryRateLimiter` counts for one instance of your application. Two parts work together:

| Part | Limits | Where |
| --- | --- | --- |
| Middleware `limit_address` | One address | A layer around the route |
| `ActionLimits::acquire_account` | An account, and an account from one address | In the handler, **before** `authenticate` |

`ActionLimits::suggested(LimitedAction::SignIn)` has values to start with. Create one limiter when the application starts and clone it: a new one in each request counts nothing. The [documentation of `web::limit`](https://docs.rs/axum-identity/0.1.0-rc.1/axum_identity/web/limit/) shows the set-up. Serve the application with `into_make_service_with_connect_info::<SocketAddr>()`, and list your proxies in `TrustedProxies`. Each has to add the caller's address to `X-Forwarded-For` or replace the header. Without the first, every request gets 500, and without the second, all users behind the proxy share one limit.

For password and email changes, use `acquire_account` in the handler, after `AuthenticatedUser`: with the ID of the session for the password, so that a thief with a stolen session cannot use up the owner's attempts, and with the ID of the user for the address. The limit by address adds up everyone in an office or mobile network. If you want it too, put `limit_address` **inside** `authenticate_with`: for these two actions it answers 401 to requests without a session and counts only the others.

A limit does not replace lockout: it is forgotten at a restart. For several instances, implement the trait `RateLimiter` with a shared store.

### Password reset

`IdentityManager::generate_password_reset_token(&user)` returns a random token that works once, for that user, within `token.password_reset_lifetime_secs` (1 hour). Changing the password, user name, email address, phone number or two-factor setting makes it useless, and so does an administrator's lockout. Only its hash is stored.

```rust
use axum_identity::SqlUserAccountStore;
use axum_identity::{IdentityError, IdentityManager, TIdentityManager};

type Users = IdentityManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;

/// Run this in the background and answer "check your mail" either way. Otherwise the answer, or
/// how long it takes, tells who has an account.
async fn request_reset(users: &Users, email: &str) -> Result<(), IdentityError<sqlx::Error>> {
    if let Some(user) = users.find_by_email(email).await? {
        let token = users.generate_password_reset_token(&user).await?;
        // The stored address, not the one typed in. The link needs the ID and the token.
        send_mail(user.email.as_deref(), &user.id, token.expose());
    }
    Ok(())
}

/// By ID, not by address: otherwise the time it takes tells who has an account.
async fn reset(
    users: &Users,
    user_id: &String,
    token: &str,
    new_password: &str,
) -> Result<(), IdentityError<sqlx::Error>> {
    let user = users.find_by_id(user_id).await?;
    let mut user = user.ok_or(IdentityError::InvalidToken)?;
    users.reset_password(&mut user, token, new_password).await
}

fn send_mail(_address: Option<&str>, _user_id: &str, _token: &str) {}
```

Limit how often one address can be sent mail. Asking again does not cancel earlier tokens, because anyone can ask.

Expired tokens and sessions are refused, but their rows stay until you call `IdentityManager::delete_expired_tokens()`, for example once a day.

### Confirming an email address or phone number

```rust
use axum_identity::SqlUserAccountStore;
use axum_identity::{IdentityError, IdentityManager, TIdentityManager, UserAccount};

type Users = IdentityManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;

async fn request(users: &Users, user: &UserAccount<String>) -> Result<(), IdentityError<sqlx::Error>> {
    let token = users.generate_email_confirmation_token(user).await?;
    // To the stored address. The link needs the user's ID and the token.
    send_link(user.email.as_deref(), &user.id, token.expose());
    Ok(())
}

/// For the page behind the link. Not on `GET`: mail scanners follow links.
async fn confirm(users: &Users, id: &str, token: &str) -> Result<(), IdentityError<sqlx::Error>> {
    let user = users.find_by_id(&id.to_owned()).await?;
    let mut user = user.ok_or(IdentityError::InvalidToken)?;
    users.confirm_email(&mut user, token).await
}

fn send_link(_address: Option<&str>, _id: &str, _token: &str) {}
```

A token works once, for one user and one address, for 24 hours. `generate_phone_confirmation_token` and `confirm_phone_number` do the same for a link in a text message, for 15 minutes. They are not made for short codes. To demand a confirmed address at sign-in, set `sign_in.require_confirmed_email`.

If you know in another way that the address belongs to the user, for example after an import, call `confirm_email_without_proof`.

## Configuration reference

### `IdentityOptions`

Every setting has a default. Read from a file, a key that does not exist is an error. Call `IdentityOptions::validate` when the application starts: it finds values that switch a protection off unnoticed, such as `default_lockout_secs = 0`. Reading the options with serde does that by itself, the managers do not. Read them where an error counts: `#[serde(flatten)] Option<IdentityOptions>` and untagged enums turn one mistake into `None` or another variant, and all settings are lost. A group read alone, such as `LockoutOptions`, is not checked.

| Field          | Type              | Default                  |
| -------------- | ----------------- | ------------------------ |
| `password`     | `PasswordOptions` | Default password options |
| `lockout`      | `LockoutOptions`  | Default lockout options  |
| `user`         | `UserOptions`     | Default user options     |
| `sign_in`      | `SignInOptions`   | Default sign-in options  |
| `token`        | `TokenOptions`    | Default token lifetimes  |
| `hashing`      | `HashingOptions`  | Default hashing options  |

### `PasswordOptions`

| Option                     | Default |
| -------------------------- | ------: |
| `required_length`          |    `15` |
| `max_length`               |   `128` |
| `required_unique_chars`    |     `5` |
| `require_digit`            | `false` |
| `require_lowercase`        | `false` |
| `require_uppercase`        | `false` |
| `require_non_alphanumeric` | `false` |

For new passwords only, wherever one is set. Signing in never applies them. Lengths count characters. [Why these values](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md#sec-8-password-policy-gaps-fixed).

A password that is the user name or email address, in upper or lower case, is refused as well. Common passwords are not blocked by themselves. Add a check with `with_password_validator`, which takes a `PasswordValidator` and applies in addition to the options. Call it again for another one: all apply. A check that needs to know the user implements `validate_for`. **A check belongs to one manager and its clones.** Use one `SignInManager` and its `identity_manager()`, or make it with `SignInManager::from_identity_manager`. Of two managers made separately, one would not have the check.

### `LockoutOptions`

| Option                 | Default |
| ---------------------- | ------: |
| `enabled`              |  `true` |
| `allowed_for_new_users` | `true` |
| `max_failed_attempts`  |     `5` |
| `default_lockout_secs` |   `300` |

### `HashingOptions`

| Option           | Default                       |
| ---------------- | ----------------------------- |
| `max_concurrent` | The number of available cores |
| `max_waiting`    | `256`                         |

How many passwords a manager and its clones hash at the same time, on Tokio's blocking threads, and how many more may wait. The next one fails at once with `IdentityError::Busy`, answered with 503. Each hash takes a core and, with the default Argon2 settings, 19 MiB. Create one manager when the application starts and clone it: another manager has a limit of its own, unless you make it with `SignInManager::from_identity_manager`.

All cores hashing at once leave little for everything else. On the 8-core machine measured, `4` signed in about 90% as many users as `8`, took half the memory, and kept other requests fast during a flood. See [Performance](#performance).

### `UserOptions`

| Option                         | Default                                                               |
| ------------------------------ | --------------------------------------------------------------------- |
| `allowed_user_name_characters` | `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+` |

### `SignInOptions`

| Option                           | Default |
| -------------------------------- | ------: |
| `require_confirmed_email`        | `false` |
| `require_confirmed_phone_number` | `false` |

### `TokenOptions`

| Option                         | Default |
| ------------------------------ | ------: |
| `password_reset_lifetime_secs` |  `3600` |
| `email_confirmation_lifetime_secs` | `86400` |
| `phone_confirmation_lifetime_secs` | `900` |
| `session_lifetime_secs`        | `28800` |
| `session_idle_secs`            | `0` (no limit). Persistent sessions never have one |
| `persistent_session_lifetime_secs` | `1209600` (14 days) |
| `fresh_proof_secs`             | `300` |

### Planned options

The following ASP.NET-style options are **Planned**:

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
| `hash_password_async` | `async fn hash_password_async(password) -> Result<String, IdentityError<E>>` | Validates and hashes a password |
| `verify_password_async` | `async fn verify_password_async(password, hash) -> Result<PasswordVerificationResult, IdentityError<E>>` | Verifies a password hash |
| `check_password_async` | `async fn check_password_async(&UserAccount<TId>, password) -> Result<bool, IdentityError<E>>` | Checks password and lockout state. Not for sign-in: use `authenticate` |
| `generate_password_reset_token` | `async fn generate_password_reset_token(&UserAccount<TId>) -> Result<SecretToken, IdentityError<E>>` | Issues a single-use, expiring reset token |
| `reset_password` | `async fn reset_password(&mut UserAccount<TId>, token, new) -> Result<(), IdentityError<E>>` | Uses up the token and changes the password in one statement |
| `with_password_validator` | `fn with_password_validator(self, impl PasswordValidator) -> Self` | Adds a check for new passwords, to those there are |
| `generate_email_confirmation_token` / `generate_phone_confirmation_token` | `async fn generate_*_confirmation_token(&UserAccount<TId>) -> Result<SecretToken, IdentityError<E>>` | Issues a single-use, expiring token for the current address |
| `confirm_email` / `confirm_phone_number` | `async fn confirm_*(&mut UserAccount<TId>, token) -> Result<(), IdentityError<E>>` | Uses up the token and confirms |
| `confirm_email_without_proof` / `confirm_phone_number_without_proof` | `async fn confirm_*_without_proof(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>` | For administrators and imports only |
| `disable_two_factor_without_proof` | `async fn disable_two_factor_without_proof(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>` | For administrators: turns two-factor off and ends all sessions |
| `delete_expired_tokens` | `async fn delete_expired_tokens() -> Result<u64, IdentityError<E>>` | Deletes rows of expired tokens and sessions |
| `renormalize_users` | `async fn renormalize_users() -> Result<RenormalizedUsers<TId>, IdentityError<E>>` | Run [once after an upgrade](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/upgrading.md#names-and-email-addresses) |

The `_async` methods hash on blocking threads, within `HashingOptions::max_concurrent`.

The methods that take or return a token, and `delete_expired_tokens`, need a store that implements `SecurityTokenStore`, and `disable_two_factor_without_proof` one that implements `TwoFactorStore`. The SQL stores implement both.

### `TIdentityManager<TId>`

| Method                                          | Signature                                                                                         | Description                                                |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `validate_password`                             | `fn validate_password(password) -> Result<(), IdentityError<E>>`                                  | Applies password policy                                    |
| `validate_user_name`                            | `fn validate_user_name(name) -> Result<(), IdentityError<E>>`                                     | Applies username policy                                    |
| `validate_email`                                | `fn validate_email(email) -> Result<(), IdentityError<E>>`                                        | Performs basic email validation                            |
| `normalize_user_name` / `normalize_email`       | `fn normalize...(&self, value: &str) -> String`                                                   | Trims and uppercases. Letters outside ASCII never become ASCII |
| `create`                                        | `async fn create(&mut UserAccount<TId>, password) -> Result<(), IdentityError<E>>`                | Creates and validates a user                               |
| `change_password`                               | `async fn change_password(&mut UserAccount<TId>, current, new) -> Result<(), IdentityError<E>>`   | Changes an existing password. Counts no failures and asks for no second factor: in a session, use `SignInManager::change_password` |
| `set_password`                                  | `async fn set_password(&mut UserAccount<TId>, password) -> Result<(), IdentityError<E>>`          | Replaces or adds a password                                |
| `remove_password`                               | `async fn remove_password(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>`                 | Removes the password and updates security state            |
| `find_by_name` / `find_by_email` / `find_by_id` | `async fn find_*() -> Result<Option<UserAccount<TId>>, IdentityError<E>>`                         | Finds users by normalized name, email or ID                |
| `update` / `delete` | `async fn update/delete(...) -> Result<...>` | Updates or deletes a user. `update` returns `ConcurrencyFailure` if the user changed since it was loaded |
| `set_email` | `async fn set_email(...) -> Result<(), IdentityError<E>>` | Changes the email address, which is then unconfirmed. Ends all sessions |
| `set_phone_number` | `async fn set_phone_number(...) -> Result<(), IdentityError<E>>` | The same for the phone number |
| `update_security_stamp`                         | `async fn update_security_stamp(&mut UserAccount<TId>) -> Result<(), IdentityError<E>>`           | Generates a new security stamp                             |
| `access_failed` | `async fn access_failed(&mut UserAccount<TId>) -> Result<bool, IdentityError<E>>` | Counts a failed sign-in and reports whether the user is locked out |
| `reset_access_failed_count` | `async fn reset_access_failed_count(...) -> Result<(), IdentityError<E>>` | Clears failures and the automatic lockout, never an administrator's |
| `is_locked_out`                                 | `fn is_locked_out(&UserAccount<TId>) -> bool`                                                     | Reports active lockout                                     |
| `set_lockout_enabled` | `async fn set_lockout_enabled(&mut UserAccount<TId>, enabled) -> Result<(), IdentityError<E>>` | Chooses whether failures can lock the user out |
| `set_lockout_end` | `async fn set_lockout_end(&mut UserAccount<TId>, Option<i64>) -> Result<(), IdentityError<E>>` | Administrator's lockout, in Unix seconds; `None` lifts every lockout |

Available methods: `has_password`, `add_password`, and `set_user_name`. **`add_password` does not check who is asking**, and a recent sign-in is not enough: whoever stole the session would own the account. Let the user prove the confirmed address first, for example with a password reset.

`set_email` and `set_phone_number` replace the value at once and mark it unconfirmed. To change an address only after the new one is confirmed, use `SignInManager::generate_email_change_token`.

### `SignInManager<TId, TStore, H>`

| Method             | Signature                                                           | Description                             |
| ------------------ | ------------------------------------------------------------------- | --------------------------------------- |
| `new`              | `fn new(user_manager, hasher: H, options: IdentityOptions) -> Self` | Constructs a sign-in manager            |
| `from_identity_manager` | `fn from_identity_manager(IdentityManager<...>) -> Self`       | The same, with the options, password checks and hashing limit of an existing manager |
| `identity_manager` | `fn identity_manager(&self) -> &IdentityManager<...>`               | Returns the underlying identity manager |
| `with_password_validator` | `fn with_password_validator(self, impl PasswordValidator) -> Self` | Adds a check for new passwords, to those there are |
| `authenticate` | `async fn authenticate(name, password, lockout_on_failure) -> Result<SignInAttempt<TId>, IdentityError<E>>` | Like `password_sign_in`, and returns the verified user for the session |
| `create_session` | `async fn create_session(&UserAccount<TId>) -> Result<SecretToken, IdentityError<E>>` | Starts a session for a user who has just proved who they are. Refuses users with two-factor on |
| `create_session_with` | `async fn create_session_with(&UserAccount<TId>, SessionStart) -> Result<SecretToken, IdentityError<E>>` | The same, and records how the user signed in. Refuses a second factor among the methods: only `TwoFactorManager` checks one |
| `find_session_user` | `async fn find_session_user(token) -> Result<Option<UserAccount<TId>>, IdentityError<E>>` | Returns the owner of a valid session |
| `authenticate_session` | `async fn authenticate_session(token) -> Result<Option<Principal<TId>>, IdentityError<E>>` | The same, with roles and claims. From the trait `SessionAuthenticator` |
| `confirm_password` | `async fn confirm_password(token, password) -> Result<SecretToken, IdentityError<E>>` | Asks for the password again and renews the session. The fifth wrong one ends it |
| `change_password` | `async fn change_password(token, current, new) -> Result<SecretToken, IdentityError<E>>` | Changes the password, keeps this session and ends the others. Counts like `confirm_password`. With two-factor on, needs a fresh proof |
| `generate_email_change_token` | `async fn generate_email_change_token(token, password, email) -> Result<SecretToken, IdentityError<E>>` | A token to send to a new address, for as long as this session lasts. Changes nothing yet. Needs a fresh proof and the current password, counted like `confirm_password` |
| `confirm_email_change` | `async fn confirm_email_change(token, email, confirmation) -> Result<SecretToken, IdentityError<E>>` | Changes to the proved address, keeps this session and ends the others |
| `change_email` | `async fn change_email(token, password, email) -> Result<SecretToken, IdentityError<E>>` | The same at once, without proof of the address. Needs a fresh proof and the current password. Refuses if `require_confirmed_email` is on |
| `find_recently_authenticated_user` | `async fn find_recently_authenticated_user(token) -> Result<UserAccount<TId>, IdentityError<E>>` | The owner of a session with a fresh proof, or `ProofRequired`. Does not show that the caller knows the password |
| `list_sessions` / `revoke_session_by_id` | `async fn list_sessions(&TId) -> Result<Vec<SessionInfo>, ...>`, `revoke_session_by_id(&TId, session_id) -> Result<bool, ...>` | Shows a user's sessions, and ends one of them. Checks no password: ask for it before ending another session |
| `revoke_session` / `revoke_sessions` | `async fn revoke_session(token) -> Result<bool, ...>`, `revoke_sessions(&TId) -> Result<u64, ...>` | Ends one session, or all sessions of a user, and with them whatever was begun there and waits for a confirmation. The second also ends sign-ins that wait for a second factor |
| `validate_security_stamp` | `async fn validate_security_stamp(&TId, stamp) -> Result<Option<UserAccount<TId>>, IdentityError<E>>` | Returns the user if a session with this stamp is still valid. Only for hosts with sessions of their own. It does not know whether the second factor was checked, nor about `revoke_sessions` |

### `TwoFactorManager<TId, TStore, P, H>`

Needs the feature `mfa`. All methods are async and return `Result<…, IdentityError<E>>`.

| Method | Signature | Description |
| --- | --- | --- |
| `new` | `fn new(sign_in, protector: P, issuer) -> Self` | `issuer` is the name that the app shows |
| `start_challenge` | `start_challenge(&UserAccount<TId>) -> SecretToken` | The second step begins. Only for the user that `authenticate` returned |
| `complete_sign_in` | `complete_sign_in(challenge, SecondFactor, persistent) -> TwoFactorAttempt<TId>` | Checks the code and starts the session |
| `confirm_identity` | `confirm_identity(token, password, SecondFactor) -> SecretToken` | A fresh proof with both factors |
| `begin_enrollment` | `begin_enrollment(token, password, Option<SecondFactor>) -> Enrollment` | A new secret, which changes nothing yet. Needs a fresh proof and the current password |
| `confirm_enrollment` | `confirm_enrollment(token, code) -> TwoFactorEnabled` | Turns two-factor on, or changes the device |
| `regenerate_recovery_codes` | `regenerate_recovery_codes(token, code) -> Vec<SecretToken>` | Replaces all recovery codes |
| `disable` | `disable(token, SecondFactor) -> SecretToken` | Turns two-factor off |
| `status` | `status(&TId) -> TwoFactorStatus` | What is set up, and how many recovery codes are left |

### `TSignInManager<TId>`

| Method             | Signature                                                                                                 | Description                                       |
| ------------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `password_sign_in` | `async fn password_sign_in(name, password, lockout_on_failure) -> Result<SignInResult, IdentityError<E>>` | Performs password sign-in policy checks           |
| `sign_in`          | `async fn sign_in(&UserAccount<TId>, persistent) -> Result<SignInResult, IdentityError<E>>`               | Checks whether the user may sign in. Starts no session, and `persistent` has no effect |
| `can_sign_in`      | `fn can_sign_in(&UserAccount<TId>) -> Result<bool, IdentityError<E>>`                                     | Applies configured email/phone confirmation rules |

Planned: external login sign-in.

### `SignInResult`

`Success`, `NotAllowed`, `LockedOut`, `RequiresTwoFactor`, and `InvalidCredentials`.

`authenticate` and `password_sign_in` return `InvalidCredentials` for an unknown user, a wrong password and a locked account, after one hash and the same database statements. **The answer does not tell who has an account, but its time can:** a wrong password takes 0.6 to 3 ms longer than an unknown name, and hashes from an import or with older settings take another time. Someone who tries many times may learn from it, as the [security notes](#security-notes) say. Details: [the security model](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md#sec-3-sign-in-revealed-which-users-exist-fixed). `NotAllowed` comes only after the right password. Only `sign_in` returns `LockedOut`.

`SignInAttempt::failure` has the real reason, as a `SignInFailure`: `UnknownUser`, `WrongPassword`, `DamagedHash`, `LockedOut` or `NotAllowed`. Log it, but never show it to the caller.

### `RoleManager<TId, TStore>` / `TRoleManager<TId>`

| Method          | Signature                                                     | Description                           |
| --------------- | ------------------------------------------------------------- | ------------------------------------- |
| `new` / `store` | `fn new(store)`, `fn store(&self) -> &TStore`                 | Constructs and exposes the role store |
| `find_by_id`    | `async fn find_by_id(&TId) -> Result<Option<Role<TId>>, E>`   | Finds a role by ID                    |
| `find_by_name`  | `async fn find_by_name(name) -> Result<Option<Role<TId>>, E>` | Finds a role by name, in any case     |
| `create`        | `async fn create(&Role<TId>) -> Result<(), E>`                | Creates a role with a unique name     |
| `update`        | `async fn update(&Role<TId>) -> Result<(), E>`                | Updates a role. Fails if it does not exist: `sqlx::Error::RowNotFound` with the SQL stores |
| `delete`        | `async fn delete(&TId) -> Result<bool, E>`                    | Deletes a role                        |

Planned: `role_exists`, role claim add/remove/get.

### `UserAccountManager<TId, TStore>` / `TUserAccountManager<TId>`

| Method                         | Signature                                                              | Description                           |
| ------------------------------ | ---------------------------------------------------------------------- | ------------------------------------- |
| `new` / `store`                | `fn new(store)`, `fn store(&self) -> &TStore`                          | Constructs and exposes the user store |
| `find_by_id`                   | `async fn find_by_id(&TId) -> Result<Option<UserAccount<TId>>, E>`     | Finds a user                          |
| `find_by_email`                | `async fn find_by_email(email) -> Result<Option<UserAccount<TId>>, E>` | Expects a normalized address          |
| `create` / `update` / `delete` | `async fn create/update/delete(...) -> Result<...>`                    | Stores the user **as given**: no validation, normalization or hashing. Use `IdentityManager` |

### `UserClaimManager<TId, TStore>` / `TUserClaimManager<TId>`

| Method          | Signature                                                     | Description                   |
| --------------- | ------------------------------------------------------------- | ----------------------------- |
| `add_claim`     | `async fn add_claim(&UserClaim<TId>) -> Result<(), E>`        | Adds a claim                  |
| `get_claims`    | `async fn get_claims(&TId) -> Result<Vec<UserClaim<TId>>, E>` | Gets claims for a user        |
| `remove_claim`  | `async fn remove_claim(user_id, claim_id) -> Result<bool, E>` | Removes a claim of this user  |
| `remove_claims` | `async fn remove_claims(&TId) -> Result<usize, E>`            | Removes all claims for a user |

Planned: add multiple, replace, remove by type/value and users-for-claim.

### `UserLoginManager<TId, TStore>` / `TUserLoginManager<TId>`

| Method          | Signature                                                                    | Description                  |
| --------------- | ---------------------------------------------------------------------------- | ---------------------------- |
| `add_login`     | `async fn add_login(&UserLogin<TId>) -> Result<(), E>`                       | Associates an external login |
| `remove_login`  | `async fn remove_login(user_id, provider, key) -> Result<bool, E>`           | Removes a login of this user |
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
| `set_token`     | `async fn set_token(&UserToken<TId>) -> Result<(), E>`                             | Stores or replaces a token    |
| `get_token`     | `async fn get_token(user_id, provider, name) -> Result<Option<UserToken<TId>>, E>` | Gets a named token            |
| `remove_token`  | `async fn remove_token(user_id, provider, name) -> Result<bool, E>`                | Removes a named token         |
| `remove_tokens` | `async fn remove_tokens(&TId) -> Result<usize, E>`                                 | Removes all tokens for a user |

### Store traits

| Trait                   | Implemented methods                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `Entity`                | `id(&self) -> Id`                                                                                                   |
| `Repository<E>`         | `find_by_id`, `create`, `update`, `delete`, `bulk_create`, `bulk_upsert`, `bulk_update`, `bulk_delete`, `find_page`; `exists` has a default |
| `UserAccountStore<TId>` | `Repository` methods plus `find_by_email`, `find_by_name`, `update_if_unchanged`, `record_failed_access`, `reset_failed_access`, `set_lockout_end`, `upgrade_password_hash`, `complete_sign_in` |
| `RoleStore<TId>`        | `Repository` methods plus `find_by_name`                                                                            |
| `UserClaimStore<TId>`   | `add_claim`, `get_claims`, `remove_claim`, `remove_claims`                                                          |
| `UserLoginStore<TId>`   | `add_login`, `remove_login`, `get_logins`, `find_by_login`                                                          |
| `UserRoleStore<TId>`    | `add_to_role`, `remove_from_role`, `get_roles_for_user`, `get_users_in_role`                                        |
| `UserTokenStore<TId>`   | `set_token`, `get_token`, `remove_token`, `remove_tokens`                                                           |
| `SecurityTokenStore<TId>` | `issue_token`, `find_token_owner`, `reset_password`, `confirm_contact`, `revoke_token`, `revoke_tokens`, `delete_expired_tokens`     |
| `SessionStore<TId>` | `issue_session`, `find_session`, `extend_session`, `count_session_attempt`, `uncount_session_attempt`, `end_exhausted_session`, `renew_session`, `change_password_in_session`, `change_email_in_session`, `confirm_email_in_session`, `list_sessions`, `revoke_session_by_id` |
| `TwoFactorStore<TId>` | 13 methods for challenges, authenticators and recovery codes: see its documentation |
| `AuthorizationStore<TId>` | `find_role_names`, `find_claims`, `find_authorized_session` (has a default) |

Role claims are **Planned**. Separate store traits for passwords, addresses and lockout, as in ASP.NET, are not.

### `PasswordHasher`

```rust
use axum_identity::core::abstractions::PasswordVerificationResult;

pub trait PasswordHasher: Send + Sync {
    /// Says why this hasher cannot take the whole password into account.
    fn check_input(&self, _password: &str) -> Result<(), String> {
        Ok(())
    }
    fn hash_password(&self, password: &str) -> Result<String, String>;
    fn verify_password(
        &self,
        password: &str,
        password_hash: &str,
    ) -> Result<PasswordVerificationResult, String>;
}
```

Available: `PasswordVerificationResult` has `Failed`, `Success`, and `SuccessRehashNeeded`. `Argon2PasswordHasher` is the default implementation and, with the feature `bcrypt`, verifies bcrypt hashes as `SuccessRehashNeeded`. A stored hash that a hasher does not support is an error, not `Failed`. So is one that would take more than the crate's hashers allow for new ones, such as bcrypt with a cost over 16.

## Extending

### Implement a custom store

Implement the narrow store trait for the entity you need, and propagate a concrete error type implementing `std::error::Error + Send + Sync + 'static`:

```rust
use axum_identity::UserAccount;
use axum_identity::core::abstractions::identity_id::IdentityId;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::user_account_store::{
    AdministratorLockout, FailedAccess, SignInCompletion, UserAccountStore,
};

struct MyUserStore;

impl<TId: IdentityId> Repository<UserAccount<TId>> for MyUserStore {
    type Error = std::io::Error;

    async fn find_by_id(&self, _id: &TId) -> Result<Option<UserAccount<TId>>, Self::Error> {
        todo!()
    }

    async fn create(&self, _entity: &UserAccount<TId>) -> Result<(), Self::Error> {
        todo!()
    }

    async fn update(&self, _entity: &UserAccount<TId>) -> Result<(), Self::Error> {
        todo!()
    }

    async fn delete(&self, _id: &TId) -> Result<bool, Self::Error> {
        todo!()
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
    async fn set_lockout_end(&self, _user_id: &TId, _lockout: Option<AdministratorLockout<'_>>) -> Result<bool, std::io::Error> { todo!() }
    async fn upgrade_password_hash(&self, _verified: &UserAccount<TId>, _password_hash: &str) -> Result<bool, std::io::Error> { todo!() }
    async fn complete_sign_in(&self, _verified: &UserAccount<TId>, _completion: SignInCompletion) -> Result<bool, std::io::Error> { todo!() }
}
```

A custom store can implement `Repository` plus the specialized store trait. Production implementations should enforce normalized lookup indexes and transaction semantics.

For password reset, sessions and role checks, also implement `SecurityTokenStore`, `SessionStore` and `AuthorizationStore`, and for two-factor `TwoFactorStore`.

### Implement a custom password hasher

```rust
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};

#[derive(Debug, Clone, Default)]
struct MyPasswordHasher;

impl PasswordHasher for MyPasswordHasher {
    fn hash_password(&self, _password: &str) -> Result<String, String> {
        todo!("return a PHC or otherwise versioned password-hash string")
    }

    fn verify_password(
        &self,
        _password: &str,
        _password_hash: &str,
    ) -> Result<PasswordVerificationResult, String> {
        todo!("compare in constant time")
    }
}
```

Never put a password or hash in an error message. Return an error, not `Failed`, for a stored hash that is damaged or in a format you do not support: a sign-in hides it from the caller and reports `SignInFailure::DamagedHash` to you. The managers call the hasher on a blocking thread, so it may take its time. `verify_password` should take about as long as `hash_password`: for an unknown user, sign-in calls the latter instead.

### Implement a custom user type

The entity is `UserAccount<TId>`. A custom `TUser`, as in ASP.NET Core Identity, is **Planned**.

For an ID type of your own, implement `IdentityId`, and the SQLx traits so that it is **stored as text of at most 36 characters**: the ID columns are text on every database. This one holds UUIDs. `Uuid` itself does not work, because SQLx sends it as binary.

```rust
use std::fmt;

use axum_identity::core::abstractions::identity_id::IdentityId;
use serde::{Deserialize, Serialize};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::{Database, Decode, Encode, Type};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct UserId(uuid::Uuid);

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl IdentityId for UserId {
    /// Unique, and impossible to guess.
    fn generate() -> Self {
        Self(uuid::Uuid::new_v4())
    }
}

impl<DB: Database> Type<DB> for UserId
where
    String: Type<DB>,
{
    fn type_info() -> DB::TypeInfo {
        String::type_info()
    }

    fn compatible(ty: &DB::TypeInfo) -> bool {
        String::compatible(ty)
    }
}

impl<'q, DB: Database> Encode<'q, DB> for UserId
where
    String: Encode<'q, DB>,
{
    fn encode_by_ref(&self, buffer: &mut DB::ArgumentBuffer) -> Result<IsNull, BoxDynError> {
        self.to_string().encode(buffer)
    }
}

impl<'r, DB: Database> Decode<'r, DB> for UserId
where
    String: Decode<'r, DB>,
{
    fn decode(value: DB::ValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(Self(String::decode(value)?.parse()?))
    }
}
```

IDs are compared exactly. On MySQL, a column of yours that refers to `user_accounts.id` or `roles.id` has to be `VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin`.

## Data model

The migrations create:

- `user_accounts`: user identity, password hash, confirmation, security stamp, lockout and 2FA fields
- `roles`: role name and normalization fields
- `user_roles`: composite user/role association
- `user_claims`: user claim type/value rows
- `user_logins`: provider/key/login association
- `user_tokens`: provider/name/value token rows, stored as given
- `security_tokens`: hashes of password reset and confirmation tokens, sessions and two-factor challenges
- `user_totp`: encrypted authenticator secrets
- `user_recovery_codes`: hashes of recovery codes

The entities expose matching Rust fields:

- `UserAccount<TId>`
- `Role<TId>`
- `UserRole<TId>`
- `UserClaim<TId>`
- `UserLogin<TId>`
- `UserToken<TId>`

`UserAccount` and `UserToken` hold secrets, so they implement neither `Serialize` nor `Deserialize`, and their `Debug` output hides them. Return `UserProfile` from a handler, and accept a type with only the fields a caller may set.

Role claims and ASP.NET EF-style `AspNet*` table names are not implemented.

## Security notes

Found a vulnerability? Please report it privately: see the [security policy](https://github.com/meccar/axum-identity/blob/develop/SECURITY.md).

- Passwords are hashed using `Argon2PasswordHasher` by default.
- With the feature `bcrypt`, existing bcrypt hashes verify, and a successful sign-in replaces them with Argon2id. Hashes of passwords over 72 bytes or with a zero byte stay. **Without the feature, users with such a hash cannot sign in.**
- Configure Argon2id through `Argon2Options`, and bcrypt with `BcryptPasswordHasher::new(cost)`. Settings outside [safe limits](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md#sec-18-weak-or-ignored-hashing-settings-fixed) are refused. A stored hash is replaced at sign-in if it is weaker than the configured settings.
- Hashing runs on blocking threads, a limited number at a time: see [`HashingOptions`](#hashingoptions).
- Never log plaintext passwords or password hashes.
- Lockout is on for users created with `IdentityManager::create`: 5 failures lock the account for 5 minutes. Anyone who knows a user name can cause this, so also limit sign-ins by IP address. See [the security model](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md) for the trade-off.
- Session tokens are as good as a password until they expire: use TLS, and keep them out of logs and URLs.
- Nothing is limited until you set it up. Limit sign-in, registration, confirmation and password reset with [rate limits](#rate-limits).
- **Put a limit on requests in front of the application**, for example in the proxy. About 2,000 requests a second that are dropped half way, without an account, take all database connections, and nothing in the crate prevents that.
- Someone who tries many times may learn from the time of a refused sign-in whether a user exists: a wrong password takes 0.6 to 3 ms longer than an unknown name, and the fifth one locks the account. Lockout and rate limits bound it.
- What the crate does by itself, and what it leaves to you, is listed in [the security model](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md#scope).
- `SignInOptions` can require a confirmed email address or phone number. Confirming one needs [a token](#confirming-an-email-address-or-phone-number).

## Performance

- **Password hashing decides how many users can sign in.** One hash with the default settings takes about 15 ms of a core and 19 MiB, on purpose. Do not weaken it for speed; limit how much of it runs with [`HashingOptions`](#hashingoptions).
- **A request with a session costs one SQL statement**, which reads the session, the user, the roles and the claims anew. Nothing is cached, so a revoked session or role stops working at once. An idle limit adds a write now and then.
- **The pool is yours.** SQLx opens at most 10 connections unless told otherwise, and asks each one whether it still works before it is used. That is a round trip more. **On MySQL it needs [one more setting](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/database-design.md#db-18-on-mysql-a-cancelled-request-left-its-transaction-open-fixed-was-high) for your own statements and transactions**, or a client that hangs up can leave one of yours open. The crate guards its own.
- **SQLite:** switch on WAL (`SqliteConnectOptions::journal_mode`). Session creation was 4 to 5 times as fast.

Measurements, how to repeat them, and advice for the pool, Tokio and Axum: [benchmarks](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/performance-benchmarks.md).

## Roadmap

- [x] Core user CRUD and password-policy operations
- [x] bcrypt password hashing
- [x] SQLx repositories and SQLite/PostgreSQL/MySQL migrations
- [x] User, role, claim, login, role-assignment and token entities
- [x] Role CRUD and basic role membership storage
- [x] Lockout fields and basic sign-in lockout behavior
- [x] Argon2id password hashing with bcrypt verification compatibility
- [x] Password existence and add-password APIs
- [x] Expiring, single-use password reset tokens
- [x] Sessions with sign-out, and security-stamp validation
- [x] Axum extractors, protected routes, and role, claim and policy guards
- [ ] Role membership by role name — after v0.1, with `RoleManager::find_by_name` until then
- [ ] Replacing claims, batches of claims, users for a claim — after v0.1
- [x] Email and phone confirmation by token
- [x] Changing an address only after confirmation
- [ ] Short phone codes — post-v0.1
- [x] Idle limit for sessions, and asking for the password again
- [x] Cookie sessions with CSRF protection, and a list of sessions
- [x] Rate limits in memory
- [ ] Rate limits shared by several instances — post-v0.1
- [ ] External login provider callback flows — post-v0.1
- [x] Two-factor sign-in with an authenticator app (TOTP) and recovery codes
- [ ] Role-claim entity, store and manager — post-v0.1
- [x] Custom password validator
- [ ] Custom normalizer and error-describer services — post-v0.1
- [ ] Claims identity and store options — post-v0.1
- [ ] A builder that makes the managers — after v0.1. `SignInManager` takes a few lines, see above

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

Dual-licensed under [MIT](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/LICENSE-MIT) or [Apache-2.0](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/LICENSE-APACHE), at your option.
