use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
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

	pub async fn find_by_id(
		&self,
		role_id: &TId,
	) -> Result<Option<Role<TId>>, <TStore as Repository<Role<TId>>>::Error> {
		self.store.find_by_id(role_id).await
	}

	pub async fn create(
		&self,
		role: &Role<TId>,
	) -> Result<(), <TStore as Repository<Role<TId>>>::Error> {
		self.store.create(role).await
	}

	pub async fn find_by_name(
		&self,
		name: &str,
	) -> Result<Option<Role<TId>>, <TStore as Repository<Role<TId>>>::Error> {
		self.store.find_by_name(name).await
	}

	pub async fn update(
		&self,
		role: &Role<TId>,
	) -> Result<(), <TStore as Repository<Role<TId>>>::Error> {
		self.store.update(role).await
	}

	pub async fn delete(
		&self,
		role_id: &TId,
	) -> Result<bool, <TStore as Repository<Role<TId>>>::Error> {
		self.store.delete(role_id).await
	}
}
