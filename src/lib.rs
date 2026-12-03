pub mod core;
pub mod infra;
pub mod services;
pub mod web;

pub use crate::core::abstractions::PasswordHasher;
pub use crate::core::config::{DatabaseProvider, IdentityConfig, IdentityIdType};
pub use crate::core::entities::{Role, UserAccount, UserClaim, UserLogin, UserRole, UserToken};
pub use crate::core::errors::IdentityError;
pub use crate::infra::security::BcryptPasswordHasher;
pub use crate::services::identity::{
	IdentityManager, RoleManager, UserAccountManager, UserClaimManager, UserLoginManager,
	UserRoleManager, UserTokenManager,
};
