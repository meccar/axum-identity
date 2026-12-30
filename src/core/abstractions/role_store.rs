use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::Role;

/// Stores roles.
pub trait RoleStore<TId: IdentityId>: Repository<Role<TId>> {
	/// Finds the role whose `normalized_name` is `name`. Expects a name that went through
	/// [`normalize_role_name`](crate::normalize_role_name).
	fn find_by_name(
		&self,
		name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<Role<TId>>, <Self as Repository<Role<TId>>>::Error>,
	> + Send;
}
