//! What is known about a session besides its owner.

/// A way in which a user proved who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthMethod {
	Password,
	/// A second factor that the host has checked. This crate has none of its own yet.
	SecondFactor,
}

impl AuthMethod {
	const ALL: [Self; 2] = [Self::Password, Self::SecondFactor];

	/// The value stored in the database. Never change one. They follow RFC 8176 where it has one.
	const fn as_str(self) -> &'static str {
		match self {
			Self::Password => "pwd",
			Self::SecondFactor => "mfa",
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
}

impl SessionStart {
	/// Name every method that the user has **just** passed, and no other: later decisions rely on
	/// it. Without any, the session counts as started in an unknown way.
	#[must_use]
	pub fn new(methods: impl IntoIterator<Item = AuthMethod>) -> Self {
		Self {
			methods: methods.into_iter().collect(),
		}
	}
}

/// Details of a session. None of them can be used to sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
	id: Option<String>,
	authenticated_at: Option<i64>,
	methods: Option<Vec<AuthMethod>>,
	expires_at: i64,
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
		}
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
