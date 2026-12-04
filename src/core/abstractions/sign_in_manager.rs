use std::error::Error;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInResult {
	Success,
	NotAllowed,
	LockedOut,
	RequiresTwoFactor,
	InvalidCredentials,
}

pub trait TSignInManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn password_sign_in(
		&self,
		user_name: &str,
		password: &str,
		lockout_on_failure: bool,
	) -> impl std::future::Future<Output = Result<SignInResult, IdentityError<Self::Error>>> + Send;

	fn sign_in(
		&self,
		user: &UserAccount<TId>,
		is_persistent: bool,
	) -> impl std::future::Future<Output = Result<SignInResult, IdentityError<Self::Error>>> + Send;

	/// Checks whether confirmation policies allow the user to sign in.
	///
	/// # Errors
	/// Returns an identity error if policy evaluation fails.
	fn can_sign_in(&self, user: &UserAccount<TId>) -> Result<bool, IdentityError<Self::Error>>;
}
