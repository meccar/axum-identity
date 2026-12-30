//! Users, sign-in, sessions and roles for [Axum](https://docs.rs/axum) applications, modelled on
//! ASP.NET Core Identity, on SQLite, PostgreSQL or MySQL.
//!
//! **This is a release candidate, and not for production.** Nobody from outside has reviewed its
//! security yet.
//!
//! # Where to start
//!
//! | You want to | Look at |
//! | --- | --- |
//! | create the tables | [`migrate`] |
//! | register users, reset passwords, confirm addresses | [`IdentityManager`] and its trait [`TIdentityManager`] |
//! | sign users in, and start and end sessions | [`SignInManager`] |
//! | protect routes | `web::auth`: `authenticate`, `AuthenticatedUser`, `authorize` |
//! | use a cookie in browsers | `web::auth::authenticate_with` |
//! | limit attempts | `web::limit` and [`ActionLimits`] |
//! | ask for a second factor | `TwoFactorManager` |
//! | assign roles and claims | [`RoleManager`], [`UserRoleManager`], [`UserClaimManager`] |
//! | change the rules | [`IdentityOptions`] |
//!
//! The [README](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/README.md) has a program with
//! routes, and the
//! [security model](https://github.com/meccar/axum-identity/blob/v0.1.0-rc.1/docs/security-model.md)
//! says what the crate does by itself and has a checklist of what your application has to do.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "sqlite")]
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use axum_identity::{
//!     Argon2PasswordHasher, IdentityOptions, SignInManager, SqlUserAccountStore, TIdentityManager,
//!     UserAccount, UserAccountManager,
//! };
//!
//! // One connection, because each one gets an in-memory database of its own.
//! let pool = sqlx::sqlite::SqlitePoolOptions::new()
//!     .max_connections(1)
//!     .connect("sqlite::memory:")
//!     .await?;
//! axum_identity::migrate(&pool).await?;
//!
//! // Create one when the application starts, and clone it.
//! let users = UserAccountManager::new(SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool));
//! let options = IdentityOptions::default();
//! let sign_in = SignInManager::new(users, Argon2PasswordHasher::default(), options);
//!
//! let mut alice = UserAccount::<String>::create("alice");
//! let users = sign_in.identity_manager();
//! users.create(&mut alice, "correct horse battery").await?;
//!
//! // `true` counts wrong passwords, and locks the account after five.
//! let attempt = sign_in.authenticate("alice", "correct horse battery", true).await?;
//! // `None` for every refusal. Show the user one message for all of them.
//! let user = attempt.user.ok_or("wrong name or password")?;
//! let token = sign_in.create_session(&user).await?;
//!
//! // Later, with the token from the request:
//! let owner = sign_in.find_session_user(token.expose()).await?;
//! assert_eq!(owner.map(|user| user.id), Some(alice.id));
//! sign_in.revoke_session(token.expose()).await?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "sqlite"))]
//! # fn main() {}
//! ```
//!
//! # Features
//!
//! | Feature | Default | What it adds |
//! | --- | --- | --- |
//! | `sqlite` | yes | SQLite |
//! | `postgres` | no | PostgreSQL |
//! | `mysql` | no | MySQL |
//! | `web` | yes | The module `web`, for Axum |
//! | `bcrypt` | yes | `BcryptPasswordHasher`, and checking of existing bcrypt hashes |
//! | `mfa` | no | `TwoFactorManager`: authenticator apps and recovery codes |
//!
//! Use one database. For PostgreSQL or MySQL, set `default-features = false`.
//!
//! # Versions
//!
//! `SQLx` 0.9 is part of the API: you pass its pool, and get its errors. The store traits can get a new
//! required method in a version that may break the API, and only there.

/// Data types, options, errors, and the traits that stores and managers implement.
pub mod core;
/// SQL stores, password hashers, encryption of secrets, and migrations.
pub mod infra;
/// The managers, which hold the rules.
pub mod services;
/// For Axum: session middleware, extractors, the check of the origin, and rate limits.
#[cfg(feature = "web")]
pub mod web;

pub use crate::core::abstractions::identity_manager::TIdentityManager;
pub use crate::core::abstractions::role_manager::TRoleManager;
pub use crate::core::abstractions::secret_protector::SecretProtector;
pub use crate::core::abstractions::security::{
	PasswordHasher, PasswordOwner, PasswordValidator, PasswordVerificationResult,
};
pub use crate::core::abstractions::session_authenticator::SessionAuthenticator;
pub use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
pub use crate::core::abstractions::user_account_manager::TUserAccountManager;
pub use crate::core::abstractions::user_claim_manager::TUserClaimManager;
pub use crate::core::abstractions::user_login_manager::TUserLoginManager;
pub use crate::core::abstractions::user_role_manager::TUserRoleManager;
pub use crate::core::abstractions::user_token_manager::TUserTokenManager;
pub use crate::core::authorization::{Policy, Principal};
pub use crate::core::config::{
	HashingOptions, IdentityOptions, LockoutOptions, PasswordOptions, SignInOptions, TokenOptions,
	UserOptions,
};
pub use crate::core::entities::{
	Role, UserAccount, UserClaim, UserLogin, UserLoginKey, UserProfile, UserRole, UserRoleKey,
	UserToken, UserTokenKey, normalize_role_name,
};
pub use crate::core::errors::IdentityError;
pub use crate::core::rate_limit::{
	ActionLimits, Decision, InMemoryRateLimiter, LimitKey, LimitedAction, Quota, RateLimiter,
};
pub use crate::core::security_token::{SecretToken, TokenPurpose};
pub use crate::core::session::{AuthMethod, SessionInfo, SessionStart};
pub use crate::infra::identity_builder::IdentityBuilder;
pub use crate::infra::migrations::{MigrationError, export_migrations, migrate};
pub use crate::infra::stores::{
	SqlRoleStore, SqlUserAccountStore, SqlUserClaimStore, SqlUserLoginStore, SqlUserRoleStore,
	SqlUserTokenStore,
};

#[cfg(feature = "bcrypt")]
pub use crate::infra::security::BcryptPasswordHasher;
pub use crate::infra::security::{Argon2Options, Argon2PasswordHasher};
#[cfg(feature = "mfa")]
pub use crate::infra::security::{SecretKeyError, SecretKeys};
#[cfg(feature = "mfa")]
pub use crate::services::identity::{
	Enrollment, SecondFactor, TwoFactorAttempt, TwoFactorEnabled, TwoFactorFailure,
	TwoFactorManager, TwoFactorStatus,
};
pub use crate::services::identity::{
	IdentityManager, RenormalizedUsers, RoleManager, SignInAttempt, SignInFailure, SignInManager,
	UserAccountManager, UserClaimManager, UserLoginManager, UserRoleManager, UserTokenManager,
};

/// Compiles the Rust code in the README.
#[cfg(all(doctest, feature = "sqlite", feature = "web", feature = "mfa"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
