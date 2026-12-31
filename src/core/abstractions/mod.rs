//! The traits that managers and stores implement, and the types they pass on.

// Public only for code written against 0.1.0-rc.1, when `Page` and `PageRequest` were in here.
#[doc(hidden)]
pub mod internal;
pub mod public;

// The paths of 0.1.0-rc.1, before these modules moved into `public`.
pub use public::{
	authorization_store, identity_id, identity_key, identity_manager, repository, role_manager,
	role_store, rows_affected, secret_protector, security, security_token_store,
	session_authenticator, session_store, sign_in_manager, sql_entity, two_factor_store,
	user_account_manager, user_account_store, user_claim_manager, user_claim_store,
	user_login_manager, user_login_store, user_role_manager, user_role_store, user_token_manager,
	user_token_store,
};

pub use public::identity_key::IdentityKey;
pub use public::security::{
	DefaultPasswordValidator, PasswordHasher, PasswordValidator, PasswordVerificationResult,
};
