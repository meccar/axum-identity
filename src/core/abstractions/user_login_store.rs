use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::UserLogin;

/// Stores the external logins of users.
pub trait UserLoginStore<TId: IdentityId>: Repository<UserLogin<TId>> {
	fn add_login(
		&self,
		login: &UserLogin<TId>,
	) -> impl std::future::Future<Output = Result<(), <Self as Repository<UserLogin<TId>>>::Error>> + Send;
	/// Removes one external login if it belongs to this user, in one statement.
	fn remove_login(
		&self,
		user_id: &TId,
		login_provider: &str,
		provider_key: &str,
	) -> impl std::future::Future<Output = Result<bool, <Self as Repository<UserLogin<TId>>>::Error>>
	+ Send;
	fn get_logins(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<Vec<UserLogin<TId>>, <Self as Repository<UserLogin<TId>>>::Error>,
	> + Send;
	fn find_by_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserLogin<TId>>, <Self as Repository<UserLogin<TId>>>::Error>,
	> + Send;
}
