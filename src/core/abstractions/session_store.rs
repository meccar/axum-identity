use std::fmt;
use std::future::Future;

use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security_token_store::SecurityTokenStore;
use crate::core::entities::UserAccount;
use crate::core::session::SessionInfo;

type StoreError<TId, S> = <S as Repository<UserAccount<TId>>>::Error;

/// Stores sessions: tokens for `TokenPurpose::Session`, with details of their own.
///
/// It is separate from [`SecurityTokenStore`] so that a store without these checks does not compile,
/// instead of silently ignoring an idle limit.
///
/// A session is *live* while its token is (see [`SecurityTokenStore`]), it has not passed its idle
/// limit, and no administrator's lockout of the user is in force. Every method here must check what
/// it names in the same atomic statement or transaction as its change, and must never make a
/// session that is no longer live valid again.
pub trait SessionStore<TId: IdentityId>: SecurityTokenStore<TId> {
	/// Stores a session if the user exists and still has the security stamp in `session`. Returns
	/// `false`, storing nothing, otherwise.
	///
	/// **This checks no password, second factor, confirmation or lockout**, and stores the methods in
	/// `session` as they are. Applications start sessions with `SignInManager` or `TwoFactorManager`.
	fn issue_session(
		&self,
		session: NewSession<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Returns a live session with its owner. Changes nothing.
	fn find_session(
		&self,
		token_hash: &str,
		now: i64,
	) -> impl Future<Output = Result<Option<StoredSession<TId>>, StoreError<TId, Self>>> + Send;

	/// Moves the idle limit forward, unless it has passed, there is none, or it is already later than
	/// `extension.only_before`. Returns whether it did.
	fn extend_session(
		&self,
		token_hash: &str,
		extension: IdleExtension,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Counts one password check in a session. Returns `false`, counting nothing, if the session has
	/// expired, passed its idle limit, or already has `max_attempts`. The user is not looked at.
	///
	/// This happens before the check, so that parallel requests cannot make more than that.
	fn count_session_attempt(
		&self,
		token_hash: &str,
		now: i64,
		max_attempts: i32,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Takes back one count of [`Self::count_session_attempt`], for a check that was not made. It must
	/// not clear the others.
	fn uncount_session_attempt(
		&self,
		token_hash: &str,
	) -> impl Future<Output = Result<(), StoreError<TId, Self>>> + Send;

	/// Deletes the session if it has at least `max_attempts`. Returns whether it did.
	fn end_exhausted_session(
		&self,
		token_hash: &str,
		max_attempts: i32,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Gives a live session a new token, records a fresh proof of identity, which replaces the old
	/// one, and sets the count of attempts back to zero. Its ID and absolute limit stay.
	///
	/// Returns `false`, changing nothing, if the session is not live or the user no longer has
	/// `renewal.security_stamp`.
	fn renew_session(
		&self,
		renewal: SessionRenewal<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Changes the password of the owner of a live session, and gives this session a new token and the
	/// new security stamp, so that it alone survives. Sets the count of attempts back to zero.
	/// Everything else about the session stays.
	///
	/// Both changes happen or none. Returns `false` if the session is not live or the user no longer
	/// has `old_security_stamp`.
	fn change_password_in_session(
		&self,
		change: SessionPasswordChange<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Like [`Self::change_password_in_session`], for the email address, which becomes unconfirmed. The
	/// count of attempts stays.
	///
	/// Fails with an error if another user has the address.
	fn change_email_in_session(
		&self,
		change: SessionEmailChange<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Like [`Self::change_email_in_session`], but the address becomes confirmed, because the user owns a
	/// live token for `TokenPurpose::EmailChange` with the hash `confirmation`, which is about this
	/// address, **and** a live session with the ID `asked_in`. That is where the change was asked for. It
	/// can be the session of `change` or another one, and may have had any number of new tokens since.
	///
	/// The checks of that token and session must be part of the same atomic step, and of parallel calls
	/// with one token only one may succeed. The new security stamp makes the token, and every other one
	/// of the user, unusable. Returns `false`, changing nothing, also if one of the two is not live.
	fn confirm_email_in_session(
		&self,
		change: SessionEmailChange<'_, TId>,
		confirmation: &str,
		asked_in: &str,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Returns the live sessions of a user, newest first and at most [`MAX_LISTED_SESSIONS`], with
	/// their times. See [`SessionInfo::with_times`].
	fn list_sessions(
		&self,
		user_id: &TId,
		now: i64,
	) -> impl Future<Output = Result<Vec<SessionInfo>, StoreError<TId, Self>>> + Send;

	/// Deletes the session with this ID if it belongs to the user, also if it gets a new token at the
	/// same moment. Returns whether there was one.
	fn revoke_session_by_id(
		&self,
		user_id: &TId,
		session_id: &str,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;
}

/// How many sessions [`SessionStore::list_sessions`] returns at most.
pub const MAX_LISTED_SESSIONS: usize = 1000;

/// A session to store. Times are seconds since the Unix epoch.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct NewSession<'a, TId> {
	pub token_hash: &'a str,
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub session_id: &'a str,
	pub created_at: i64,
	pub expires_at: i64,
	/// `None` if it is not known when the user proved who they are.
	pub authenticated_at: Option<i64>,
	pub auth_methods: Option<&'a str>,
	/// `None` for a session without an idle limit.
	pub idle_expires_at: Option<i64>,
}

impl<'a, TId> NewSession<'a, TId> {
	/// A session without an idle limit, about which nothing else is known.
	///
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, created_at: i64, expires_at: i64) -> Self {
		Self {
			token_hash: "",
			user_id,
			security_stamp: "",
			session_id: "",
			created_at,
			expires_at,
			authenticated_at: None,
			auth_methods: None,
			idle_expires_at: None,
		}
	}
}

impl<TId: fmt::Debug> fmt::Debug for NewSession<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("NewSession")
			.field("user_id", &self.user_id)
			.field("session_id", &self.session_id)
			.field("created_at", &self.created_at)
			.field("expires_at", &self.expires_at)
			.field("authenticated_at", &self.authenticated_at)
			.field("auth_methods", &self.auth_methods)
			.field("idle_expires_at", &self.idle_expires_at)
			.finish_non_exhaustive()
	}
}

/// A live session and its owner, as they are now. Times are seconds since the Unix epoch.
///
/// Another store builds it with [`Self::new`] and then sets the other fields.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
#[non_exhaustive]
pub struct StoredSession<TId> {
	#[sqlx(flatten)]
	pub user: UserAccount<TId>,
	pub session_id: Option<String>,
	pub authenticated_at: Option<i64>,
	pub auth_methods: Option<String>,
	pub idle_expires_at: Option<i64>,
	pub expires_at: i64,
}

impl<TId> StoredSession<TId> {
	/// A session without an idle limit, about which nothing else is known.
	#[must_use]
	pub fn new(user: UserAccount<TId>, expires_at: i64) -> Self {
		Self {
			user,
			session_id: None,
			authenticated_at: None,
			auth_methods: None,
			idle_expires_at: None,
			expires_at,
		}
	}
}

/// How to move an idle limit, for [`SessionStore::extend_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdleExtension {
	pub now: i64,
	pub idle_expires_at: i64,
	/// Leaves a later limit alone, which keeps most requests from writing.
	pub only_before: i64,
}

impl IdleExtension {
	/// Moves every earlier limit. Set `only_before` to write less often.
	#[must_use]
	pub fn new(now: i64, idle_expires_at: i64) -> Self {
		Self {
			now,
			idle_expires_at,
			only_before: idle_expires_at,
		}
	}
}

/// A fresh proof of identity, for [`SessionStore::renew_session`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SessionRenewal<'a, TId> {
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub old_token_hash: &'a str,
	pub new_token_hash: &'a str,
	pub now: i64,
	pub auth_methods: Option<&'a str>,
}

impl<'a, TId> SessionRenewal<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64) -> Self {
		Self {
			user_id,
			security_stamp: "",
			old_token_hash: "",
			new_token_hash: "",
			now,
			auth_methods: None,
		}
	}
}

impl<TId: fmt::Debug> fmt::Debug for SessionRenewal<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SessionRenewal")
			.field("user_id", &self.user_id)
			.field("now", &self.now)
			.field("auth_methods", &self.auth_methods)
			.finish_non_exhaustive()
	}
}

/// What to check and write for [`SessionStore::change_password_in_session`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SessionPasswordChange<'a, TId> {
	pub user_id: &'a TId,
	pub old_security_stamp: &'a str,
	pub old_token_hash: &'a str,
	pub now: i64,
	pub new_token_hash: &'a str,
	pub password_hash: &'a str,
	pub security_stamp: &'a str,
	pub concurrency_stamp: &'a str,
}

impl<'a, TId> SessionPasswordChange<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64) -> Self {
		Self {
			user_id,
			old_security_stamp: "",
			old_token_hash: "",
			now,
			new_token_hash: "",
			password_hash: "",
			security_stamp: "",
			concurrency_stamp: "",
		}
	}
}

impl<TId: fmt::Debug> fmt::Debug for SessionPasswordChange<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SessionPasswordChange")
			.field("user_id", &self.user_id)
			.field("now", &self.now)
			.finish_non_exhaustive()
	}
}

/// What to check and write for [`SessionStore::change_email_in_session`] and
/// [`SessionStore::confirm_email_in_session`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SessionEmailChange<'a, TId> {
	pub user_id: &'a TId,
	pub old_security_stamp: &'a str,
	pub old_token_hash: &'a str,
	pub now: i64,
	pub new_token_hash: &'a str,
	pub email: &'a str,
	pub normalized_email: &'a str,
	pub security_stamp: &'a str,
	pub concurrency_stamp: &'a str,
}

impl<'a, TId> SessionEmailChange<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64) -> Self {
		Self {
			user_id,
			old_security_stamp: "",
			old_token_hash: "",
			now,
			new_token_hash: "",
			email: "",
			normalized_email: "",
			security_stamp: "",
			concurrency_stamp: "",
		}
	}
}

impl<TId: fmt::Debug> fmt::Debug for SessionEmailChange<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SessionEmailChange")
			.field("user_id", &self.user_id)
			.field("now", &self.now)
			.finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn debug_output_hides_hashes_and_stamps() {
		let session = NewSession {
			token_hash: "secret-1",
			user_id: &"alice",
			security_stamp: "secret-2",
			session_id: "id",
			created_at: 1,
			expires_at: 2,
			authenticated_at: None,
			auth_methods: None,
			idle_expires_at: None,
		};
		let renewal = SessionRenewal {
			user_id: &"alice",
			security_stamp: "secret-0",
			old_token_hash: "secret-1",
			new_token_hash: "secret-2",
			now: 1,
			auth_methods: Some("pwd"),
		};
		let change = SessionPasswordChange {
			user_id: &"alice",
			old_security_stamp: "secret-1",
			old_token_hash: "secret-2",
			now: 1,
			new_token_hash: "secret-3",
			password_hash: "secret-4",
			security_stamp: "secret-5",
			concurrency_stamp: "secret-6",
		};
		let email = SessionEmailChange {
			user_id: &"alice",
			old_security_stamp: "secret-1",
			old_token_hash: "secret-2",
			now: 1,
			new_token_hash: "secret-3",
			email: "secret-4",
			normalized_email: "secret-5",
			security_stamp: "secret-6",
			concurrency_stamp: "secret-7",
		};
		let text = format!("{session:?} {renewal:?} {change:?} {email:?}");
		assert!(text.contains("alice"));
		assert!(!text.contains("secret"), "{text}");
	}
}
