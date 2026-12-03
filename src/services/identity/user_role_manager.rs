use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_role_store::UserRoleStore;
use crate::core::entities::UserRole;
use std::marker::PhantomData;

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

	/// Assigns a role to a user.
	///
	/// # Arguments
	///
	/// * `user_role` - The user-role relationship to create.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to assign the role.
	pub async fn add_to_role(
		&self,
		user_role: &UserRole<TId>,
	) -> Result<(), <TStore as Repository<UserRole<TId>>>::Error> {
		self.store.add_to_role(user_role).await
	}

	/// Removes a role from a user.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user.
	/// * `role_id` - The ID of the role to remove.
	///
	/// # Returns
	///
	/// `true` if the role assignment was removed, or `false` if no matching assignment was found.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to remove the role assignment.
	pub async fn remove_from_role(
		&self,
		user_id: &TId,
		role_id: &TId,
	) -> Result<bool, <TStore as Repository<UserRole<TId>>>::Error> {
		self.store.remove_from_role(user_id, role_id).await
	}

	/// Retrieves all roles assigned to a user.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user.
	///
	/// # Returns
	///
	/// A list of user-role relationships belonging to the specified user.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to retrieve the user's roles.
	pub async fn get_roles_for_user(
		&self,
		user_id: &TId,
	) -> Result<Vec<UserRole<TId>>, <TStore as Repository<UserRole<TId>>>::Error> {
		self.store.get_roles_for_user(user_id).await
	}

	/// Retrieves all users assigned to a role.
	///
	/// # Arguments
	///
	/// * `role_id` - The ID of the role.
	///
	/// # Returns
	///
	/// A list of user-role relationships associated with the specified role.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to retrieve the users in the role.
	pub async fn get_users_in_role(
		&self,
		role_id: &TId,
	) -> Result<Vec<UserRole<TId>>, <TStore as Repository<UserRole<TId>>>::Error> {
		self.store.get_users_in_role(role_id).await
	}
}
