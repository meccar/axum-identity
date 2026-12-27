//! What is known about a session besides its owner.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A way in which a user proved who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthMethod {
	Password,
	/// A second factor, which only this crate can record: see `TwoFactorManager`.
	SecondFactor,
	/// That second factor was a recovery code, so the user may have lost the authenticator. Comes
	/// together with [`Self::SecondFactor`].
	RecoveryCode,
}

impl AuthMethod {
	const ALL: [Self; 3] = [Self::Password, Self::SecondFactor, Self::RecoveryCode];

	/// The value stored in the database. Never change one. They follow RFC 8176 where it has one.
	const fn as_str(self) -> &'static str {
		match self {
			Self::Password => "pwd",
			Self::SecondFactor => "mfa",
			// RFC 8176 has none.
			Self::RecoveryCode => "recovery",
		}
	}
}

/// The stored form of `methods`, or `None` if there are none.
pub(crate) fn format_methods(methods: &[AuthMethod]) -> Option<String> {
	let words: Vec<_> = AuthMethod::ALL
		.into_iter()
		.filter(|method| methods.contains(method))
		.map(AuthMethod::as_str)
		.collect();
	(!words.is_empty()).then(|| words.join(" "))
}

/// Words that this version does not know are left out, so they never count as proof.
fn parse_methods(text: &str) -> Vec<AuthMethod> {
	AuthMethod::ALL
		.into_iter()
		.filter(|method| text.split(' ').any(|word| word == method.as_str()))
		.collect()
}

/// How a session starts, for `SignInManager::create_session_with`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStart {
	pub methods: Vec<AuthMethod>,
	/// See [`Self::persistent`].
	pub persistent: bool,
}

impl SessionStart {
	/// Name every method that the user has **just** passed, and no other: later decisions rely on
	/// it. Without any, the session counts as started in an unknown way.
	#[must_use]
	pub fn new(methods: impl IntoIterator<Item = AuthMethod>) -> Self {
		Self {
			methods: methods.into_iter().collect(),
			persistent: false,
		}
	}

	/// Whether the user asked to stay signed in. The session then lasts for
	/// `TokenOptions::persistent_session_lifetime_secs`, and has no idle limit.
	#[must_use]
	pub fn persistent(mut self, persistent: bool) -> Self {
		self.persistent = persistent;
		self
	}
}

/// How far ahead the clock of another server may be, in seconds. A proof from later than that is none:
/// a clock that was wrong for a moment would make it last for as long.
const CLOCK_DIFFERENCE: i64 = 60;

/// Details of a session. None of them can be used to sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
	id: Option<String>,
	authenticated_at: Option<i64>,
	methods: Option<Vec<AuthMethod>>,
	expires_at: i64,
	started_at: Option<i64>,
	last_used_at: Option<i64>,
}

impl SessionInfo {
	/// `methods` in the form in which `SessionStore` receives them.
	#[must_use]
	pub fn new(
		id: Option<String>,
		authenticated_at: Option<i64>,
		methods: Option<&str>,
		expires_at: i64,
	) -> Self {
		Self {
			id,
			authenticated_at,
			methods: methods.map(parse_methods),
			expires_at,
			started_at: None,
			last_used_at: None,
		}
	}

	/// Adds when the session started, and when it was last used if that is known.
	#[must_use]
	pub fn with_times(mut self, started_at: i64, last_used_at: Option<i64>) -> Self {
		self.started_at = Some(started_at);
		self.last_used_at = last_used_at;
		self
	}

	/// Identifies the session, also after its token changed. `None` for a session from a version
	/// without IDs.
	#[must_use]
	pub fn id(&self) -> Option<&str> {
		self.id.as_deref()
	}

	/// When the user last proved who they are, in seconds since the Unix epoch. `None` if that is not
	/// known: treat it as too long ago.
	#[must_use]
	pub fn authenticated_at(&self) -> Option<i64> {
		self.authenticated_at
	}

	/// How the user proved it then. `None` if that is not known: do not assume a second factor.
	#[must_use]
	pub fn methods(&self) -> Option<&[AuthMethod]> {
		self.methods.as_deref()
	}

	/// Whether the user proved who they are at most `limit` ago, in whatever way: with two-factor on, a
	/// password alone counts too. Unknown is not recent, and neither is a time more than a minute ahead.
	#[must_use]
	pub fn authenticated_within(&self, limit: Duration) -> bool {
		let now = SystemTime::now().duration_since(UNIX_EPOCH);
		let now = now.map_or(i64::MAX, |now| {
			i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
		});
		let limit = i64::try_from(limit.as_secs()).unwrap_or(i64::MAX);
		self.authenticated_at.is_some_and(|at| {
			at.saturating_sub(now) <= CLOCK_DIFFERENCE && now.saturating_sub(at) <= limit
		})
	}

	/// Whether the user proved who they are at most `limit` ago, with a second factor if they have one.
	pub(crate) fn is_fresh_proof(&self, two_factor_enabled: bool, limit: Duration) -> bool {
		let second_factor = self
			.methods()
			.is_some_and(|methods| methods.contains(&AuthMethod::SecondFactor));
		self.authenticated_within(limit) && (second_factor || !two_factor_enabled)
	}

	/// When the user signed in, in seconds since the Unix epoch. Known only in
	/// `SignInManager::list_sessions`.
	#[must_use]
	pub fn started_at(&self) -> Option<i64> {
		self.started_at
	}

	/// When the session was last used, or up to a tenth of the idle limit before that. Known only in
	/// `SignInManager::list_sessions`, only for a session with an idle limit, and only once it has been
	/// used for longer than that tenth.
	#[must_use]
	pub fn last_used_at(&self) -> Option<i64> {
		self.last_used_at
	}

	/// When the session ends at the latest, in seconds since the Unix epoch. An idle limit can end it
	/// sooner.
	#[must_use]
	pub fn expires_at(&self) -> i64 {
		self.expires_at
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn stored_methods_can_be_read_again_and_unknown_words_prove_nothing() {
		let (password, second) = (AuthMethod::Password, AuthMethod::SecondFactor);
		assert_eq!(format_methods(&[]), None);
		assert_eq!(
			format_methods(&[second, password, second]).as_deref(),
			Some("pwd mfa")
		);
		assert_eq!(parse_methods("pwd mfa"), [password, second]);
		assert_eq!(parse_methods("pwd mfa2 MFA"), [password]);
		assert_eq!(parse_methods(""), []);
	}
}
