use std::error::Error;

use super::identity_id::IdentityId;
use crate::core::entities::UserClaim;

/// Abstraction for user claim management.
pub trait TUserClaimManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn add_claim(
		&self,
		claim: &UserClaim<TId>,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

	fn get_claims(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<Vec<UserClaim<TId>>, Self::Error>> + Send;

	/// Removes one claim of this user. Returns `false` if the user has no such claim, also if it
	/// belongs to someone else.
	fn remove_claim(
		&self,
		user_id: &TId,
		claim_id: &TId,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

	fn remove_claims(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<Output = Result<usize, Self::Error>> + Send;
}
