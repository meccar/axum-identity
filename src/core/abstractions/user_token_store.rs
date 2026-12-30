use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::UserToken;

/// Stores tokens of other services for users.
pub trait UserTokenStore<TId: IdentityId>: Repository<UserToken<TId>> {
	/// Stores the token, or replaces the value of the one this user already has for the same
	/// provider and name. Must be atomic: of simultaneous calls, one value wins.
	fn set_token(
		&self,
		token: &UserToken<TId>,
	) -> impl std::future::Future<Output = Result<(), <Self as Repository<UserToken<TId>>>::Error>> + Send;
	fn get_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserToken<TId>>, <Self as Repository<UserToken<TId>>>::Error>,
	> + Send;
	fn remove_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> impl std::future::Future<Output = Result<bool, <Self as Repository<UserToken<TId>>>::Error>>
	+ Send;
	fn remove_tokens(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<usize, <Self as Repository<UserToken<TId>>>::Error>,
	> + Send;
}
