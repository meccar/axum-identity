use std::error::Error;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;

/// The outcome of a sign-in. Later versions can add some, so a `match` needs a `_` arm, which should
/// refuse the sign-in:
///
/// ```compile_fail,E0004
/// use axum_identity::SignInResult::{self, *};
/// fn accepted(result: SignInResult) -> bool {
///     match result {
///         Success => true,
///         NotAllowed | LockedOut | RequiresTwoFactor | InvalidCredentials => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignInResult {
	Success,
	/// A confirmation that the options require is missing.
	NotAllowed,
	/// Returned by [`TSignInManager::sign_in`] only. A password sign-in reports a lockout as
	/// [`Self::InvalidCredentials`], because the caller has not proved to be the user.
	LockedOut,
	RequiresTwoFactor,
	InvalidCredentials,
}

/// Checks passwords at sign-in. Prefer [`SignInManager::authenticate`](crate::SignInManager::authenticate),
/// which also returns the user to start a session for.
pub trait TSignInManager<TId: IdentityId>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	/// Checks a user name and password.
	///
	/// An unknown user, a wrong password and a locked account all give
	/// [`SignInResult::InvalidCredentials`].
	///
	/// This returns only the result. To start a session, use
	/// [`SignInManager::authenticate`](crate::SignInManager::authenticate), which also returns the
	/// user that was checked. Loading the user after this call is not safe: if the password has just
	/// changed, the session would get the new security stamp from the old password.
	///
	/// # Errors
	/// Returns [`IdentityError::ConcurrencyFailure`] if the user kept changing during the attempt,
	/// [`IdentityError::Busy`] if too many passwords are waiting, or an error if the store or the
	/// password hasher fails.
	fn password_sign_in(
		&self,
		user_name: &str,
		password: &str,
		lockout_on_failure: bool,
	) -> impl std::future::Future<Output = Result<SignInResult, IdentityError<Self::Error>>> + Send;

	/// Checks whether a user may sign in without a password, for example after an external login.
	///
	/// Decides on the stored user, not on `user`. This starts no session.
	///
	/// # Errors
	/// Returns [`IdentityError::UserNotFound`] if the user is gone,
	/// [`IdentityError::SecurityStampMismatch`] if `user` is out of date, or a store error.
	fn sign_in(
		&self,
		user: &UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<SignInResult, IdentityError<Self::Error>>> + Send;

	/// Checks whether confirmation policies allow the user to sign in.
	///
	/// # Errors
	/// Returns an identity error if policy evaluation fails.
	fn can_sign_in(&self, user: &UserAccount<TId>) -> Result<bool, IdentityError<Self::Error>>;
}
