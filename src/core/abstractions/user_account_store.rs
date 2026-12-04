use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::UserAccount;

pub trait UserAccountStore<TId: IdentityId>: Repository<UserAccount<TId>> {
	fn find_by_email(
		&self,
		email: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	fn find_by_name(
		&self,
		name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;
}
