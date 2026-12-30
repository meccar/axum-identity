use std::future::Future;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::session_store::{SessionStore, StoredSession};
use crate::core::entities::{UserAccount, UserClaim};

/// A live session, and what its owner may do.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizedSession<TId> {
	pub session: StoredSession<TId>,
	/// As [`AuthorizationStore::find_role_names`] returns them.
	pub role_names: Vec<String>,
	pub claims: Vec<UserClaim<TId>>,
}

impl<TId> AuthorizedSession<TId> {
	/// For a store of your own.
	#[must_use]
	pub fn new(
		session: StoredSession<TId>,
		role_names: Vec<String>,
		claims: Vec<UserClaim<TId>>,
	) -> Self {
		Self {
			session,
			role_names,
			claims,
		}
	}
}

/// Reads what a user may do.
///
/// All roles and claims of the user are read again for **each request with a session**. Keep them to a
/// few dozen. 500 claims take several milliseconds more, and 5,000 take tens of them, for every
/// request. Nothing limits the number, so do not let users add their own, and keep other data about
/// them in a table of yours.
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

	/// Finds a live session as [`SessionStore::find_session`] does, together with what its owner may
	/// do. Every request with a session calls it once.
	///
	/// This version takes three queries. Override it with one if the database allows: it has to read
	/// all of it anew each time, because a removed role has to take effect at once.
	fn find_authorized_session(
		&self,
		token_hash: &str,
		now: i64,
	) -> impl Future<
		Output = Result<
			Option<AuthorizedSession<TId>>,
			<Self as Repository<UserAccount<TId>>>::Error,
		>,
	> + Send
	where
		Self: SessionStore<TId>,
	{
		find_in_three_queries(self, token_hash, now)
	}
}

/// What a store does that has no better way. A function, so that a test can run it with a store that
/// has one.
pub(crate) async fn find_in_three_queries<TId, S>(
	store: &S,
	token_hash: &str,
	now: i64,
) -> Result<Option<AuthorizedSession<TId>>, <S as Repository<UserAccount<TId>>>::Error>
where
	TId: IdentityId,
	S: AuthorizationStore<TId> + SessionStore<TId> + ?Sized,
{
	let Some(session) = store.find_session(token_hash, now).await? else {
		return Ok(None);
	};
	let role_names = store.find_role_names(&session.user.id).await?;
	let claims = store.find_claims(&session.user.id).await?;
	Ok(Some(AuthorizedSession {
		session,
		role_names,
		claims,
	}))
}
