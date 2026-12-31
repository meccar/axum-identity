use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserToken;

/// Abstraction for user authentication token management.
pub trait TUserTokenManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn set_token(
		&self,
		token: &UserToken<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	fn get_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> impl std::future::Future<Output = Result<Option<UserToken<TId>>, Self::Error>> + Send;

	fn remove_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

	fn remove_tokens(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<usize, Self::Error>> + Send;
}
