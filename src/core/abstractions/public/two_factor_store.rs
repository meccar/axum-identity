use std::fmt;
use std::future::Future;

use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::session_store::{NewSession, SessionStore, StoredSession};
use crate::core::entities::UserAccount;

type StoreError<TId, S> = <S as Repository<UserAccount<TId>>>::Error;

/// Stores authenticators, recovery codes, and the challenge between the password and the second
/// factor.
///
/// A challenge is a token for `TokenPurpose::TwoFactor`, and *live* under the same conditions as a
/// session. Every method must check what it names in the same atomic statement or transaction as its
/// change. Whatever changes several rows locks the user first, as everywhere.
///
/// Implementations receive secrets encrypted and codes hashed, never in plain text.
pub trait TwoFactorStore<TId: IdentityId>: SessionStore<TId> {
	/// Stores a challenge, like [`SessionStore::issue_session`]. Its ID becomes that of the session.
	fn issue_challenge(
		&self,
		challenge: NewSession<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Returns a live challenge with its owner.
	fn find_challenge(
		&self,
		token_hash: &str,
		now: i64,
	) -> impl Future<Output = Result<Option<StoredSession<TId>>, StoreError<TId, Self>>> + Send;

	/// Counts one attempt at a challenge. Returns `false`, counting nothing, if it has expired or
	/// already has `max_attempts`.
	fn count_challenge_attempt(
		&self,
		token_hash: &str,
		now: i64,
		max_attempts: i32,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Turns a live challenge into a session, so that it works once. Sets the user's count of failed
	/// sign-ins back to zero, unless an automatic lockout is in force.
	///
	/// Returns `false`, changing nothing, if the challenge is not live or the user no longer has
	/// `completion.security_stamp`.
	fn complete_challenge(
		&self,
		completion: ChallengeCompletion<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Returns the authenticator of a user, also one that is not confirmed yet.
	fn find_authenticator(
		&self,
		user_id: &TId,
	) -> impl Future<Output = Result<Option<StoredAuthenticator>, StoreError<TId, Self>>> + Send;

	/// Stores a secret that waits for its first code, in place of an earlier one that waits. The
	/// secret in use stays. Returns `false` if the user no longer has the security stamp.
	fn set_pending_secret(
		&self,
		pending: PendingSecret<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Puts the waiting secret to use, replaces the recovery codes, turns two-factor on, and gives the
	/// user new stamps and the session a new token. All of it or nothing.
	///
	/// Returns `false` if the session is not live, the user no longer has the old security stamp, or
	/// the waiting secret is another one or has expired.
	fn confirm_authenticator(
		&self,
		confirmation: AuthenticatorConfirmation<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Counts one code **before** it is checked, as if it were wrong. Returns `false`, counting nothing,
	/// if there is no authenticator, a pause is in force, or a limit has been reached.
	///
	/// The same statement starts the pause, at every `limits.pause_after`th code in a row. The failures
	/// of the current and the previous window together count towards `limits.max_failures`, so no
	/// period of that length can have more.
	fn count_code_attempt(
		&self,
		user_id: &TId,
		now: i64,
		limits: CodeLimits,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Accepts a code that was right: records its step, takes back the count of this attempt, and
	/// ends the row of failures and the pause.
	///
	/// Returns `false`, changing nothing, if a code of this or a later step has been used, or the
	/// secret has changed. Of parallel calls with one code, only one may succeed.
	fn accept_code(
		&self,
		code: AcceptedCode<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Uses up a recovery code. Returns `false` if the user has no such unused code.
	fn use_recovery_code(
		&self,
		user_id: &TId,
		code_hash: &str,
		now: i64,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// How many recovery codes are left.
	fn count_recovery_codes(
		&self,
		user_id: &TId,
	) -> impl Future<Output = Result<i64, StoreError<TId, Self>>> + Send;

	/// Replaces all recovery codes. Returns `false` if the user no longer has the security stamp, or
	/// has no authenticator in use.
	fn replace_recovery_codes(
		&self,
		codes: NewRecoveryCodes<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Deletes the authenticator and the recovery codes, turns two-factor off, and gives the user new
	/// stamps. All of it or nothing.
	///
	/// With `removal.session`, that session gets a new token and goes on, and must be live. Without, an
	/// administrator does this: a lockout does not matter. Returns `false` if the user no longer has
	/// the old security stamp.
	fn remove_two_factor(
		&self,
		removal: TwoFactorRemoval<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;
}

/// Hides everything but the user and the time.
macro_rules! redacted {
	($($name:ident),+) => {$(
		impl<TId: fmt::Debug> fmt::Debug for $name<'_, TId> {
			fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.debug_struct(stringify!($name))
					.field("user_id", &self.user_id)
					.field("now", &self.now)
					.finish_non_exhaustive()
			}
		}
	)+};
}
redacted!(
	ChallengeCompletion,
	PendingSecret,
	AuthenticatorConfirmation,
	AcceptedCode,
	NewRecoveryCodes,
	TwoFactorRemoval
);

/// For [`TwoFactorStore::complete_challenge`]. Times are seconds since the Unix epoch.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct ChallengeCompletion<'a, TId> {
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub challenge_hash: &'a str,
	pub session_hash: &'a str,
	pub now: i64,
	pub auth_methods: &'a str,
	pub expires_at: i64,
	pub idle_expires_at: Option<i64>,
}

impl<'a, TId> ChallengeCompletion<'a, TId> {
	/// A session without an idle limit.
	///
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64, expires_at: i64) -> Self {
		Self {
			user_id,
			security_stamp: "",
			challenge_hash: "",
			session_hash: "",
			now,
			auth_methods: "",
			expires_at,
			idle_expires_at: None,
		}
	}
}

/// An authenticator as stored. The secrets are encrypted.
#[derive(Clone, PartialEq, Eq, Default, FromRow)]
#[non_exhaustive]
pub struct StoredAuthenticator {
	pub secret: Option<String>,
	pub pending_secret: Option<String>,
	pub pending_expires_at: Option<i64>,
	/// The time step of the last accepted code.
	pub last_used_step: Option<i64>,
	/// Wrong codes in a row.
	pub failed_count: i32,
	pub previous_failures: i32,
	pub window_failures: i32,
	/// No code is accepted before.
	pub retry_after: Option<i64>,
}

impl fmt::Debug for StoredAuthenticator {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("StoredAuthenticator")
			.field("in_use", &self.secret.is_some())
			.field("failed_count", &self.failed_count)
			.field("previous_failures", &self.previous_failures)
			.field("window_failures", &self.window_failures)
			.field("retry_after", &self.retry_after)
			.finish_non_exhaustive()
	}
}

/// For [`TwoFactorStore::set_pending_secret`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PendingSecret<'a, TId> {
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub secret: &'a str,
	pub now: i64,
	pub expires_at: i64,
}

impl<'a, TId> PendingSecret<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64, expires_at: i64) -> Self {
		Self {
			user_id,
			security_stamp: "",
			secret: "",
			now,
			expires_at,
		}
	}
}

/// For [`TwoFactorStore::confirm_authenticator`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AuthenticatorConfirmation<'a, TId> {
	pub user_id: &'a TId,
	pub old_security_stamp: &'a str,
	pub now: i64,
	/// The waiting secret, as stored.
	pub pending_secret: &'a str,
	/// The time step of its first code, which must not work again.
	pub step: i64,
	pub recovery_code_hashes: &'a [String],
	pub security_stamp: &'a str,
	pub concurrency_stamp: &'a str,
	pub session: SessionChange<'a>,
}

impl<'a, TId> AuthenticatorConfirmation<'a, TId> {
	/// Without recovery codes, and with the step 0.
	///
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64, session: SessionChange<'a>) -> Self {
		Self {
			user_id,
			old_security_stamp: "",
			now,
			pending_secret: "",
			step: 0,
			recovery_code_hashes: &[],
			security_stamp: "",
			concurrency_stamp: "",
			session,
		}
	}
}

/// A new token and proof for the session in which two-factor changes.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SessionChange<'a> {
	pub old_token_hash: &'a str,
	pub new_token_hash: &'a str,
	pub auth_methods: &'a str,
}

impl<'a> SessionChange<'a> {
	/// The hash that the session has, the one that it gets, and its proof.
	#[must_use]
	pub fn new(old_token_hash: &'a str, new_token_hash: &'a str, auth_methods: &'a str) -> Self {
		Self {
			old_token_hash,
			new_token_hash,
			auth_methods,
		}
	}
}

impl fmt::Debug for SessionChange<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SessionChange")
			.field("auth_methods", &self.auth_methods)
			.finish_non_exhaustive()
	}
}

/// For [`TwoFactorStore::count_code_attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodeLimits {
	/// The most wrong codes, both in a row and in any period of `window_secs`. Then the authenticator
	/// stays off until it is replaced.
	pub max_failures: i32,
	pub window_secs: i64,
	pub pause_after: i32,
	pub pause_secs: i64,
}

impl CodeLimits {
	/// At most `max_failures` wrong codes in `window_secs`, and a pause of `pause_secs` after
	/// `pause_after` of them in a row.
	#[must_use]
	pub fn new(max_failures: i32, window_secs: i64, pause_after: i32, pause_secs: i64) -> Self {
		Self {
			max_failures,
			window_secs,
			pause_after,
			pause_secs,
		}
	}
}

/// For [`TwoFactorStore::accept_code`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AcceptedCode<'a, TId> {
	pub user_id: &'a TId,
	pub now: i64,
	/// The secret that the code was checked against, as stored.
	pub secret: &'a str,
	/// The same secret, perhaps encrypted with a newer key.
	pub new_secret: &'a str,
	pub step: i64,
}

impl<'a, TId> AcceptedCode<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64, step: i64) -> Self {
		Self {
			user_id,
			now,
			secret: "",
			new_secret: "",
			step,
		}
	}
}

/// For [`TwoFactorStore::replace_recovery_codes`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct NewRecoveryCodes<'a, TId> {
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub now: i64,
	pub code_hashes: &'a [String],
}

impl<'a, TId> NewRecoveryCodes<'a, TId> {
	/// The stamp is empty, and matches nothing. Set it before use.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64, code_hashes: &'a [String]) -> Self {
		Self {
			user_id,
			security_stamp: "",
			now,
			code_hashes,
		}
	}
}

/// For [`TwoFactorStore::remove_two_factor`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct TwoFactorRemoval<'a, TId> {
	pub user_id: &'a TId,
	pub old_security_stamp: &'a str,
	pub now: i64,
	pub security_stamp: &'a str,
	pub concurrency_stamp: &'a str,
	pub session: Option<SessionChange<'a>>,
}

impl<'a, TId> TwoFactorRemoval<'a, TId> {
	/// Outside a session.
	///
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(user_id: &'a TId, now: i64) -> Self {
		Self {
			user_id,
			old_security_stamp: "",
			now,
			security_stamp: "",
			concurrency_stamp: "",
			session: None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn debug_output_hides_secrets_hashes_and_stamps() {
		let session = SessionChange {
			old_token_hash: "secret-1",
			new_token_hash: "secret-2",
			auth_methods: "pwd",
		};
		let confirmation = AuthenticatorConfirmation {
			user_id: &"alice",
			old_security_stamp: "secret-3",
			now: 1,
			pending_secret: "secret-4",
			step: 2,
			recovery_code_hashes: &["secret-5".to_owned()],
			security_stamp: "secret-6",
			concurrency_stamp: "secret-7",
			session,
		};
		let stored = StoredAuthenticator {
			secret: Some("secret-8".into()),
			pending_secret: Some("secret-9".into()),
			..StoredAuthenticator::default()
		};
		let text = format!("{session:?} {confirmation:?} {stored:?}");
		assert!(text.contains("alice") && text.contains("in_use: true"));
		assert!(!text.contains("secret-"), "{text}");
	}
}
