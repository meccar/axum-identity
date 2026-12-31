use crate::core::abstractions::authorization_store::{AuthorizationStore, AuthorizedSession};
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::session_store::SessionStore;
use crate::core::entities::UserAccount;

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
