use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::UserClaim;

/// Stores the claims of users.
pub trait UserClaimStore<TId: IdentityId>: Repository<UserClaim<TId>> {
	fn add_claim(
		&self,
		claim: &UserClaim<TId>,
	) -> impl std::future::Future<Output = Result<(), <Self as Repository<UserClaim<TId>>>::Error>> + Send;
	fn get_claims(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<Vec<UserClaim<TId>>, <Self as Repository<UserClaim<TId>>>::Error>,
	> + Send;
	/// Removes one claim if it belongs to this user, in one statement.
	fn remove_claim(
		&self,
		user_id: &TId,
		claim_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, <Self as Repository<UserClaim<TId>>>::Error>>
	+ Send;
	fn remove_claims(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<usize, <Self as Repository<UserClaim<TId>>>::Error>,
	> + Send;
}
