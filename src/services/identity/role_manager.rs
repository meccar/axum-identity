use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::role_manager::TRoleManager;
use crate::core::abstractions::role_store::RoleStore;
use crate::core::entities::Role;

#[derive(Debug, Clone)]
pub struct RoleManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: std::marker::PhantomData<TId>,
}

impl<TId: IdentityId, TStore> RoleManager<TId, TStore>
where
	TStore: RoleStore<TId>,
{
	pub fn new(store: TStore) -> Self {
		Self {
			store,
			_marker: std::marker::PhantomData,
		}
	}

	pub fn store(&self) -> &TStore {
		&self.store
	}

	/// Finds a role by identifier.
	///
	/// # Errors
	/// Returns the repository error if lookup fails.
	pub async fn find_by_id(
		&self,
		role_id: &TId,
	) -> Result<Option<Role<TId>>, <TStore as Repository<Role<TId>>>::Error> {
		self.store.find_by_id(role_id).await
	}

	/// Creates a new role.
	///
	/// # Errors
	/// Returns the repository error if the creation fails.
	pub async fn create(
		&self,
		role: &Role<TId>,
	) -> Result<(), <TStore as Repository<Role<TId>>>::Error> {
		self.store.create(role).await
	}

	/// Finds a role by its name.
	///
	/// # Errors
	/// Returns the repository error if the lookup fails.
	pub async fn find_by_name(
		&self,
		name: &str,
	) -> Result<Option<Role<TId>>, <TStore as Repository<Role<TId>>>::Error> {
		self.store.find_by_name(name).await
	}

	/// Updates an existing role.
	///
	/// # Errors
	/// Returns the repository error if the update fails.
	pub async fn update(
		&self,
		role: &Role<TId>,
	) -> Result<(), <TStore as Repository<Role<TId>>>::Error> {
		self.store.update(role).await
	}

	/// Deletes a role by identifier.
	///
	/// # Errors
	/// Returns the repository error if the deletion fails.
	pub async fn delete(
		&self,
		role_id: &TId,
	) -> Result<bool, <TStore as Repository<Role<TId>>>::Error> {
		self.store.delete(role_id).await
	}
}

impl<TId, TStore> TRoleManager<TId> for RoleManager<TId, TStore>
where
	TId: IdentityId,
	TStore: RoleStore<TId>,
{
	type Error = <TStore as Repository<Role<TId>>>::Error;

	async fn find_by_id(&self, role_id: &TId) -> Result<Option<Role<TId>>, Self::Error> {
		self.store.find_by_id(role_id).await
	}

	async fn find_by_name(&self, name: &str) -> Result<Option<Role<TId>>, Self::Error> {
		self.store.find_by_name(name).await
	}

	async fn create(&self, role: &Role<TId>) -> Result<(), Self::Error> {
		self.store.create(role).await
	}

	async fn update(&self, role: &Role<TId>) -> Result<(), Self::Error> {
		self.store.update(role).await
	}

	async fn delete(&self, role_id: &TId) -> Result<bool, Self::Error> {
		self.store.delete(role_id).await
	}
}
