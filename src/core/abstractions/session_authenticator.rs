use std::error::Error;
use std::future::Future;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::authorization::Principal;
use crate::core::errors::IdentityError;

/// Turns a session token into the signed-in user. `SignInManager` implements it.
pub trait SessionAuthenticator: Clone + Send + Sync + 'static {
	type Id: IdentityId;
	type Error: Error + Send + Sync + 'static;

	/// Returns the user who owns the session, or `None` if the session is not valid.
	///
	/// # Errors
	/// Returns an error if the session could not be checked. Treat that as not signed in.
	fn authenticate_session(
		&self,
		token: &str,
	) -> impl Future<Output = Result<Option<Principal<Self::Id>>, IdentityError<Self::Error>>> + Send;
}
