use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserAccount;

/// Reads and writes users as they are given.
///
/// Nothing here validates, normalizes, hashes or checks who is asking. Applications use
/// `IdentityManager`, which does the first three.
pub trait TUserAccountManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn find_by_id(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<Option<UserAccount<TId>>, Self::Error>> + Send;

	/// Expects a normalized address, as `IdentityManager::find_by_email` passes it.
	fn find_by_email(
		&self,
		email: &str,
	) -> impl std::future::Future<Output = Result<Option<UserAccount<TId>>, Self::Error>> + Send;

	/// Stores the user without checks: a password in `password_hash` would be stored readable.
	fn create(
		&self,
		user: &UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	/// Writes every column, whatever changed since `user` was loaded. Fails if the user is gone.
	///
	/// An outdated copy brings back an old password, security stamp or lockout, and nothing checks
	/// whether an address may be marked as confirmed. Use `IdentityManager::update`, which does.
	fn update(
		&self,
		user: &UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	fn delete(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;
}
