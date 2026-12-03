use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;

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

	pub async fn find_by_id(
		&self,
		user_id: &TId,
	) -> Result<Option<UserAccount<TId>>, <TStore as Repository<UserAccount<TId>>>::Error> {
		self.store.find_by_id(user_id).await
	}

	pub async fn find_by_email(
		&self,
		email: &str,
	) -> Result<Option<UserAccount<TId>>, <TStore as Repository<UserAccount<TId>>>::Error> {
		self.store.find_by_email(email).await
	}

	pub async fn create(
		&self,
		user: &UserAccount<TId>,
	) -> Result<(), <TStore as Repository<UserAccount<TId>>>::Error> {
		self.store.create(user).await
	}

	pub async fn update(
		&self,
		user: &UserAccount<TId>,
	) -> Result<(), <TStore as Repository<UserAccount<TId>>>::Error> {
		self.store.update(user).await
	}

	pub async fn delete(
		&self,
		user_id: &TId,
	) -> Result<bool, <TStore as Repository<UserAccount<TId>>>::Error> {
		self.store.delete(user_id).await
	}
}
