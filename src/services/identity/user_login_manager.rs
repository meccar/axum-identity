use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_login_manager::TUserLoginManager;
use crate::core::abstractions::user_login_store::UserLoginStore;
use crate::core::entities::UserLogin;

/// Links users with their identities at other providers. It does not sign anyone in.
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
}

impl<TId, TStore> TUserLoginManager<TId> for UserLoginManager<TId, TStore>
where
	TId: IdentityId,
	TStore: UserLoginStore<TId>,
{
	type Error = <TStore as Repository<UserLogin<TId>>>::Error;

	async fn add_login(&self, login: &UserLogin<TId>) -> Result<(), Self::Error> {
		self.store.add_login(login).await
	}

	async fn remove_login(
		&self,
		user_id: &TId,
		login_provider: &str,
		provider_key: &str,
	) -> Result<bool, Self::Error> {
		self.store
			.remove_login(user_id, login_provider, provider_key)
			.await
	}

	async fn get_logins(&self, user_id: &TId) -> Result<Vec<UserLogin<TId>>, Self::Error> {
		self.store.get_logins(user_id).await
	}

	async fn find_by_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> Result<Option<UserLogin<TId>>, Self::Error> {
		self.store.find_by_login(login_provider, provider_key).await
	}
}
