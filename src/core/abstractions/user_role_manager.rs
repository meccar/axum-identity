use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserRole;

/// Who has which role, by ID.
///
/// **Adding a role grants its rights, and nothing here checks who is asking.** Never take a
/// [`UserRole`] from a request as it is.
pub trait TUserRoleManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn add_to_role(
		&self,
		user_role: &UserRole<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	fn remove_from_role(
		&self,
		user_id: &TId,
		role_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

	fn get_roles_for_user(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<Vec<UserRole<TId>>, Self::Error>> + Send;

	fn get_users_in_role(
		&self,
		role_id: &TId,
	) -> impl std::future::Future<Output = Result<Vec<UserRole<TId>>, Self::Error>> + Send;
}
