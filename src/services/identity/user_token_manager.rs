use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_token_manager::TUserTokenManager;
use crate::core::abstractions::user_token_store::UserTokenStore;
use crate::core::entities::UserToken;

/// Stores tokens of other services for a user, as given and **not encrypted**. Not for sessions.
#[derive(Debug, Clone)]
pub struct UserTokenManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: std::marker::PhantomData<TId>,
}

impl<TId: IdentityId, TStore> UserTokenManager<TId, TStore>
where
	TStore: UserTokenStore<TId>,
{
	/// Creates a new user token manager.
	///
	/// # Arguments
	///
	/// * `store` - The repository used to manage user tokens.
	pub fn new(store: TStore) -> Self {
		Self {
			store,
			_marker: std::marker::PhantomData,
		}
	}

	/// Returns a reference to the underlying token store.
	pub fn store(&self) -> &TStore {
		&self.store
	}
}

impl<TId, TStore> TUserTokenManager<TId> for UserTokenManager<TId, TStore>
where
	TId: IdentityId,
	TStore: UserTokenStore<TId>,
{
	type Error = <TStore as Repository<UserToken<TId>>>::Error;

	async fn set_token(&self, token: &UserToken<TId>) -> Result<(), Self::Error> {
		self.store.set_token(token).await
	}

	async fn get_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<Option<UserToken<TId>>, Self::Error> {
		self.store.get_token(user_id, login_provider, name).await
	}

	async fn remove_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<bool, Self::Error> {
		self.store.remove_token(user_id, login_provider, name).await
	}

	async fn remove_tokens(&self, user_id: &TId) -> Result<usize, Self::Error> {
		self.store.remove_tokens(user_id).await
	}
}
