//! Random credentials that the crate issues: password reset and confirmation tokens, and sessions.

use std::fmt;

use rand::TryRngCore;
use sha2::{Digest, Sha256};

/// What a token may be used for. A token issued for one purpose is worthless for any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenPurpose {
	PasswordReset,
	Session,
	EmailConfirmation,
	PhoneConfirmation,
	/// Puts a confirmed address in place of the old one.
	EmailChange,
	/// Between the password and the second factor.
	TwoFactor,
}

impl TokenPurpose {
	/// The value stored in the database. Never change one: that would invalidate issued tokens.
	#[must_use]
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::PasswordReset => "password-reset",
			Self::Session => "session",
			Self::EmailConfirmation => "email-confirmation",
			Self::PhoneConfirmation => "phone-confirmation",
			Self::EmailChange => "email-change",
			Self::TwoFactor => "two-factor",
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
		Self(hex(&random_bytes()))
	}

	/// Creates a token that says in which session it was asked for. The ID stands in front and is no
	/// secret, but the hash covers it, so nobody can put in another.
	pub(crate) fn generate_in_session(session_id: &str) -> Self {
		Self(format!("{session_id}.{}", Self::generate().0))
	}

	/// For other secrets that are shown once.
	#[cfg(feature = "mfa")]
	pub(crate) fn from_text(text: String) -> Self {
		Self(text)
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

/// The ID in a token from [`SecretToken::generate_in_session`], as whoever sent the token claims.
pub(crate) fn session_in(token: &str) -> Option<&str> {
	token.rsplit_once('.').map(|(session_id, _)| session_id)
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

/// Like [`hash_token`], for a token that is about one email address or phone number. With any other,
/// the hash differs, so the token proves nothing about it.
pub(crate) fn hash_token_about(purpose: TokenPurpose, address: &str, token: &str) -> String {
	let mut hasher = Sha256::new();
	hasher.update(purpose.as_str());
	hasher.update([0]);
	// With the length, no two pairs of address and token give the same input.
	hasher.update((address.len() as u64).to_be_bytes());
	hasher.update(address);
	hasher.update(token);
	hex(&hasher.finalize())
}

/// # Panics
/// Panics if the operating system cannot supply random bytes.
pub(crate) fn random_bytes() -> [u8; 32] {
	let mut bytes = [0; 32];
	rand::rngs::OsRng
		.try_fill_bytes(&mut bytes)
		.expect("the operating system supplies random bytes");
	bytes
}

pub(crate) fn hex(bytes: &[u8]) -> String {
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
	fn a_token_names_the_session_it_was_asked_for_in() {
		let token = SecretToken::generate_in_session("01ABC");
		assert_eq!(token.expose().len(), 5 + 1 + 64);
		assert_eq!(session_in(token.expose()), Some("01ABC"));
		assert_eq!(session_in("a.b.c"), Some("a.b"));
		assert_eq!(session_in(SecretToken::generate().expose()), None);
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

	#[test]
	fn the_hash_of_a_confirmation_token_depends_on_everything() {
		use TokenPurpose::{EmailConfirmation, PhoneConfirmation};
		let hashes = std::collections::HashSet::from([
			hash_token_about(EmailConfirmation, "ab", "c"),
			hash_token_about(EmailConfirmation, "a", "bc"),
			hash_token_about(EmailConfirmation, "ab", "d"),
			hash_token_about(EmailConfirmation, "aB", "c"),
			hash_token_about(PhoneConfirmation, "ab", "c"),
			hash_token(EmailConfirmation, "c"),
		]);
		assert_eq!(hashes.len(), 6);
	}
}
