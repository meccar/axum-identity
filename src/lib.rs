pub mod core;
pub mod infra;
pub mod services;
pub mod web;

pub use crate::core::abstractions::PasswordHasher;
pub use crate::core::abstractions::identity_manager::TIdentityManager;
pub use crate::core::abstractions::role_manager::TRoleManager;
pub use crate::core::abstractions::user_account_manager::TUserAccountManager;
pub use crate::core::abstractions::user_claim_manager::TUserClaimManager;
pub use crate::core::abstractions::user_login_manager::TUserLoginManager;
pub use crate::core::abstractions::user_role_manager::TUserRoleManager;
pub use crate::core::abstractions::user_token_manager::TUserTokenManager;
pub use crate::core::config::{DatabaseProvider, IdentityConfig, IdentityIdType};
pub use crate::core::entities::{Role, UserAccount, UserClaim, UserLogin, UserRole, UserToken};
pub use crate::core::errors::IdentityError;
pub use crate::infra::security::BcryptPasswordHasher;
pub use crate::services::identity::{
	IdentityManager, RoleManager, UserAccountManager, UserClaimManager, UserLoginManager,
	UserRoleManager, UserTokenManager,
};
