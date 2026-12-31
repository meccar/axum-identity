use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::Role;

/// Abstraction for role management.
pub trait TRoleManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn find_by_id(
		&self,
		role_id: &TId,
	) -> impl std::future::Future<Output = Result<Option<Role<TId>>, Self::Error>> + Send;

	/// Finds a role by its name. Case and surrounding whitespace do not matter.
	fn find_by_name(
		&self,
		name: &str,
	) -> impl std::future::Future<Output = Result<Option<Role<TId>>, Self::Error>> + Send;

	/// Creates a role. Fails if another one has the same name, whatever its case.
	fn create(
		&self,
		role: &Role<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	/// Updates a role. Fails if it does not exist, or if another one has the same name, whatever its
	/// case.
	fn update(
		&self,
		role: &Role<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	fn delete(
		&self,
		role_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;
}
