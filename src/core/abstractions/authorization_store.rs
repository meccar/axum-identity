use std::future::Future;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::{UserAccount, UserClaim};

/// Reads what a user may do.
pub trait AuthorizationStore<TId: IdentityId>: Repository<UserAccount<TId>> {
	/// Returns the names of the user's roles. A role without a name is left out.
	fn find_role_names(
		&self,
		user_id: &TId,
	) -> impl Future<Output = Result<Vec<String>, <Self as Repository<UserAccount<TId>>>::Error>> + Send;

	/// Returns the user's claims.
	fn find_claims(
		&self,
		user_id: &TId,
	) -> impl Future<
		Output = Result<Vec<UserClaim<TId>>, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;
}
