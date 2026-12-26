mod role;
mod user_account;
mod user_claim;
mod user_login;
mod user_profile;
mod user_role;
mod user_token;

pub use role::{Role, normalize_role_name};
pub use user_account::UserAccount;
pub use user_claim::UserClaim;
pub use user_login::{UserLogin, UserLoginKey};
pub use user_profile::UserProfile;
pub use user_role::{UserRole, UserRoleKey};
pub use user_token::{UserToken, UserTokenKey};

/// Shows whether a secret is set, but not what it is.
fn redacted(secret: Option<&String>) -> Option<&'static str> {
	secret.map(|_| "[redacted]")
}
