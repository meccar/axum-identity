/// Normalizes usernames and email addresses before persistence and lookup.
///
/// ```
/// use axum_identity::core::abstractions::security::{LookupNormalizer, UpperInvariantLookupNormalizer};
/// let normalizer = UpperInvariantLookupNormalizer;
/// assert_eq!(normalizer.normalize_email("  Alice@Example.com "), "ALICE@EXAMPLE.COM");
/// ```
pub trait LookupNormalizer: Send + Sync {
	/// Normalizes a username.
	fn normalize_user_name(&self, user_name: &str) -> String;
	/// Normalizes an email address.
	fn normalize_email(&self, email: &str) -> String;
}

/// The uppercase-invariant lookup normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpperInvariantLookupNormalizer;

impl LookupNormalizer for UpperInvariantLookupNormalizer {
	fn normalize_user_name(&self, user_name: &str) -> String {
		user_name.trim().to_uppercase()
	}

	fn normalize_email(&self, email: &str) -> String {
		email.trim().to_uppercase()
	}
}
