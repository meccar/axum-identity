//! Random credentials that the crate issues: password reset tokens and sessions.

use std::fmt;

use rand::TryRngCore;
use sha2::{Digest, Sha256};

/// What a token may be used for. A token issued for one purpose is worthless for any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenPurpose {
	PasswordReset,
	Session,
}

impl TokenPurpose {
	/// The value stored in the database. Never change one: that would invalidate issued tokens.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::PasswordReset => "password-reset",
			Self::Session => "session",
		}
	}
}

/// A credential in plain text, to be handed to its owner once.
///
/// It is not stored anywhere, and it cannot be printed, compared or serialized by accident: read
/// it with [`Self::expose`].
#[derive(Clone)]
pub struct SecretToken(String);

impl SecretToken {
	/// Creates a token from 256 random bits of the operating system, as 64 hexadecimal digits.
	///
	/// # Panics
	/// Panics if the operating system cannot supply random bytes. There is no safe way to go on.
	pub(crate) fn generate() -> Self {
		let mut bytes = [0; 32];
		rand::rngs::OsRng
			.try_fill_bytes(&mut bytes)
			.expect("the operating system supplies random bytes");
		Self(hex(&bytes))
	}

	#[cfg(feature = "web")]
	pub(crate) fn from_request(token: &str) -> Self {
		Self(token.to_owned())
	}

	/// Returns the plain text. Send it only to the owner, over TLS, and never log it.
	#[must_use]
	pub fn expose(&self) -> &str {
		&self.0
	}
}

impl fmt::Debug for SecretToken {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("SecretToken([redacted])")
	}
}

/// The form in which a token is stored and looked up.
///
/// A fast hash is enough, because a random 256-bit token cannot be guessed. The purpose is part of
/// the input, so the hash of one token differs between purposes.
pub(crate) fn hash_token(purpose: TokenPurpose, token: &str) -> String {
	let mut hasher = Sha256::new();
	hasher.update(purpose.as_str());
	hasher.update([0]);
	hasher.update(token);
	hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
	use fmt::Write;
	bytes
		.iter()
		.fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
			let _ = write!(text, "{byte:02x}");
			text
		})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn tokens_are_long_unique_and_redacted() {
		let tokens: std::collections::HashSet<_> =
			(0..1000).map(|_| SecretToken::generate().0).collect();
		assert_eq!(tokens.len(), 1000);
		assert!(tokens.iter().all(|t| t.len() == 64));
		let token = SecretToken::generate();
		assert!(!format!("{token:?}").contains(token.expose()));
	}

	#[test]
	fn the_hash_is_sha256_and_depends_on_the_purpose() {
		// printf 'session\0abc' | shasum -a 256
		assert_eq!(
			hash_token(TokenPurpose::Session, "abc"),
			"cb61287a59987eb0d3b6357e5b48944abbdee296f4bf364b6fa78a6b5ee22e77"
		);
		assert_ne!(
			hash_token(TokenPurpose::Session, "abc"),
			hash_token(TokenPurpose::PasswordReset, "abc")
		);
	}
}
