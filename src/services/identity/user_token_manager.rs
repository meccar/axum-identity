use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_token_store::UserTokenStore;
use crate::core::entities::UserToken;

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

	/// Sets the user's authentication token.
	///
	/// # Arguments
	///
	/// * `token` - The user token to store.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to store the token.
	pub async fn set_token(
		&self,
		token: &UserToken<TId>,
	) -> Result<(), <TStore as Repository<UserToken<TId>>>::Error> {
		self.store.set_token(token).await
	}

	/// Retrieves a user's authentication token.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user who owns the token.
	/// * `login_provider` - The name of the login provider.
	/// * `name` - The name identifying the token.
	///
	/// # Returns
	///
	/// `Some(UserToken)` if a matching token exists, or `None` otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to retrieve the token.
	pub async fn get_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<Option<UserToken<TId>>, <TStore as Repository<UserToken<TId>>>::Error> {
		self.store.get_token(user_id, login_provider, name).await
	}

	/// Removes a user's authentication token.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user who owns the token.
	/// * `login_provider` - The name of the login provider.
	/// * `name` - The name identifying the token.
	///
	/// # Returns
	///
	/// `true` if a token was removed, or `false` if no matching token was found.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to remove the token.
	pub async fn remove_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<bool, <TStore as Repository<UserToken<TId>>>::Error> {
		self.store.remove_token(user_id, login_provider, name).await
	}

	/// Removes all authentication tokens belonging to a user.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user whose tokens should be removed.
	///
	/// # Returns
	///
	/// The number of tokens successfully removed.
	///
	/// # Errors
	///
	/// Returns an error if the underlying repository fails to remove the tokens.
	pub async fn remove_tokens(
		&self,
		user_id: &TId,
	) -> Result<usize, <TStore as Repository<UserToken<TId>>>::Error> {
		self.store.remove_tokens(user_id).await
	}
}
