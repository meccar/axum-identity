use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_role_manager::TUserRoleManager;
use crate::core::abstractions::user_role_store::UserRoleStore;
use crate::core::entities::UserRole;
use std::marker::PhantomData;

/// Gives roles to users, and takes them away.
#[derive(Debug, Clone)]
pub struct UserRoleManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: PhantomData<TId>,
}

impl<TId: IdentityId, TStore> UserRoleManager<TId, TStore>
where
	TStore: UserRoleStore<TId>,
{
	/// Creates a new user role manager.
	///
	/// # Arguments
	///
	/// * `store` - The repository used to manage user-role relationships.
	pub fn new(store: TStore) -> Self {
		Self {
			store,
			_marker: PhantomData,
		}
	}

	/// Returns a reference to the underlying role store.
	pub fn store(&self) -> &TStore {
		&self.store
	}
}

impl<TId, TStore> TUserRoleManager<TId> for UserRoleManager<TId, TStore>
where
	TId: IdentityId,
	TStore: UserRoleStore<TId>,
{
	type Error = <TStore as Repository<UserRole<TId>>>::Error;

	async fn add_to_role(&self, user_role: &UserRole<TId>) -> Result<(), Self::Error> {
		self.store.add_to_role(user_role).await
	}

	async fn remove_from_role(&self, user_id: &TId, role_id: &TId) -> Result<bool, Self::Error> {
		self.store.remove_from_role(user_id, role_id).await
	}

	async fn get_roles_for_user(&self, user_id: &TId) -> Result<Vec<UserRole<TId>>, Self::Error> {
		self.store.get_roles_for_user(user_id).await
	}

	async fn get_users_in_role(&self, role_id: &TId) -> Result<Vec<UserRole<TId>>, Self::Error> {
		self.store.get_users_in_role(role_id).await
	}
}
