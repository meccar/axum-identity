//! For applications that use the crate, or write stores, hashers and ID types of their own.

pub mod authorization_store;
mod dialect;
pub mod identity_id;
pub mod identity_key;
pub mod identity_manager;
mod pagination;
pub mod repository;
pub mod role_manager;
pub mod role_store;
pub mod rows_affected;
pub mod secret_protector;
pub mod security;
pub mod security_token_store;
pub mod session_authenticator;
pub mod session_store;
pub mod sign_in_manager;
pub mod sql_entity;
pub mod two_factor_store;
pub mod user_account_manager;
pub mod user_account_store;
pub mod user_claim_manager;
pub mod user_claim_store;
pub mod user_login_manager;
pub mod user_login_store;
pub mod user_role_manager;
pub mod user_role_store;
pub mod user_token_manager;
pub mod user_token_store;

pub use dialect::Dialect;
pub use pagination::{Page, PageRequest};
