use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserAccount;

/// Abstraction for user account management.
pub trait TUserAccountManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn find_by_id(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<Option<UserAccount<TId>>, Self::Error>> + Send;

	fn find_by_email(
		&self,
		email: &str,
	) -> impl std::future::Future<Output = Result<Option<UserAccount<TId>>, Self::Error>> + Send;

	fn create(
		&self,
		user: &UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	/// Writes every column, whatever changed since `user` was loaded.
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
