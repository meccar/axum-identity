use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_login_store::UserLoginStore;
use crate::core::entities::UserLogin;

#[derive(Debug, Clone)]
pub struct UserLoginManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: std::marker::PhantomData<TId>,
}

impl<TId: IdentityId, TStore> UserLoginManager<TId, TStore>
where
	TStore: UserLoginStore<TId>,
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

	pub async fn add_login(
		&self,
		login: &UserLogin<TId>,
	) -> Result<(), <TStore as Repository<UserLogin<TId>>>::Error> {
		self.store.add_login(login).await
	}

	pub async fn remove_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> Result<bool, <TStore as Repository<UserLogin<TId>>>::Error> {
		self.store.remove_login(login_provider, provider_key).await
	}

	pub async fn get_logins(
		&self,
		user_id: &TId,
	) -> Result<Vec<UserLogin<TId>>, <TStore as Repository<UserLogin<TId>>>::Error> {
		self.store.get_logins(user_id).await
	}

	pub async fn find_by_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> Result<Option<UserLogin<TId>>, <TStore as Repository<UserLogin<TId>>>::Error> {
		self.store.find_by_login(login_provider, provider_key).await
	}
}
