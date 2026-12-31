use crate::UserRole;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;

/// Stores which user has which role.
pub trait UserRoleStore<TId: IdentityId>: Repository<UserRole<TId>> {
	fn add_to_role(
		&self,
		user_role: &UserRole<TId>,
	) -> impl std::future::Future<Output = Result<(), <Self as Repository<UserRole<TId>>>::Error>> + Send;
	fn remove_from_role(
		&self,
		user_id: &TId,
		role_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, <Self as Repository<UserRole<TId>>>::Error>> + Send;
	fn get_roles_for_user(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<Vec<UserRole<TId>>, <Self as Repository<UserRole<TId>>>::Error>,
	> + Send;
	fn get_users_in_role(
		&self,
		role_id: &TId,
	) -> impl std::future::Future<
		Output = Result<Vec<UserRole<TId>>, <Self as Repository<UserRole<TId>>>::Error>,
	> + Send;
}
