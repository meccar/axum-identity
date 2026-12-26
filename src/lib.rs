pub mod core;
pub mod infra;
pub mod services;
#[cfg(feature = "web")]
pub mod web;

pub use crate::core::abstractions::identity_manager::TIdentityManager;
pub use crate::core::abstractions::role_manager::TRoleManager;
pub use crate::core::abstractions::secret_protector::SecretProtector;
pub use crate::core::abstractions::session_authenticator::SessionAuthenticator;
pub use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
pub use crate::core::abstractions::user_account_manager::TUserAccountManager;
pub use crate::core::abstractions::user_claim_manager::TUserClaimManager;
pub use crate::core::abstractions::user_login_manager::TUserLoginManager;
pub use crate::core::abstractions::user_role_manager::TUserRoleManager;
pub use crate::core::abstractions::user_token_manager::TUserTokenManager;
pub use crate::core::authorization::{Policy, Principal};
pub use crate::core::config::{
	DatabaseProvider, HashingOptions, IdentityConfig, IdentityIdType, IdentityOptions,
	LockoutOptions, PasswordOptions, SignInOptions, TokenOptions, UserOptions,
};
pub use crate::core::entities::{
	Role, UserAccount, UserClaim, UserLogin, UserLoginKey, UserProfile, UserRole, UserRoleKey,
	UserToken, UserTokenKey, normalize_role_name,
};
pub use crate::core::errors::{IdentityError, IdentityErrorDescription, IdentityResult};
pub use crate::core::rate_limit::{
	ActionLimits, Decision, InMemoryRateLimiter, LimitKey, LimitedAction, Quota, RateLimiter,
};
pub use crate::core::security_token::{SecretToken, TokenPurpose};
pub use crate::core::session::{AuthMethod, SessionInfo, SessionStart};
pub use crate::infra::identity_builder::IdentityBuilder;
pub use crate::infra::migrations::{MigrationError, export_migrations, migrate};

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
