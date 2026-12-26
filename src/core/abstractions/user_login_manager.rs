use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserLogin;

/// Links between users and identities at external providers.
///
/// This only stores them. Add a login only after the provider has proved the identity in the same
/// flow, because whoever controls it could then sign in as the user.
pub trait TUserLoginManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn add_login(
		&self,
		login: &UserLogin<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	/// Removes one external login of this user. Returns `false` if the user has no such login, also
	/// if it belongs to someone else.
	fn remove_login(
		&self,
		user_id: &TId,
		login_provider: &str,
		provider_key: &str,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

	fn get_logins(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<Vec<UserLogin<TId>>, Self::Error>> + Send;

	fn find_by_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> impl std::future::Future<Output = Result<Option<UserLogin<TId>>, Self::Error>> + Send;
}
