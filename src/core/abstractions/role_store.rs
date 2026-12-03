use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::Role;

pub trait RoleStore<TId: IdentityId>: Repository<Role<TId>> {
	fn find_by_name(
		&self,
		name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<Role<TId>>, <Self as Repository<Role<TId>>>::Error>,
	> + Send;
}
