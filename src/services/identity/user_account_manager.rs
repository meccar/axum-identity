use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_account_manager::TUserAccountManager;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;

/// Stores users **as given**, without checks. Applications use [`IdentityManager`](crate::IdentityManager).
#[derive(Debug, Clone)]
pub struct UserAccountManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: std::marker::PhantomData<TId>,
}

impl<TId: IdentityId, TStore> UserAccountManager<TId, TStore>
where
	TStore: UserAccountStore<TId>,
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

impl<TId, TStore> TUserAccountManager<TId> for UserAccountManager<TId, TStore>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
{
	type Error = <TStore as Repository<UserAccount<TId>>>::Error;

	async fn find_by_id(&self, user_id: &TId) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.store.find_by_id(user_id).await
	}

	async fn find_by_email(&self, email: &str) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.store.find_by_email(email).await
	}

	async fn create(&self, user: &UserAccount<TId>) -> Result<(), Self::Error> {
		self.store.create(user).await
	}

	async fn update(&self, user: &UserAccount<TId>) -> Result<(), Self::Error> {
		self.store.update(user).await
	}

	async fn delete(&self, user_id: &TId) -> Result<bool, Self::Error> {
		self.store.delete(user_id).await
	}
}
