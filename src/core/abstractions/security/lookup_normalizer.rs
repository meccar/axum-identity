use crate::core::normalization::normalize;

/// Normalizes user names and email addresses. The managers do not take one yet: they always work like
/// [`UpperInvariantLookupNormalizer`].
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

/// Ignores case and surrounding ASCII whitespace, like `IdentityManager`. A letter outside ASCII is never
/// treated as an ASCII one, so `m\u{131}ke@example.com` is not `mike@example.com`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpperInvariantLookupNormalizer;

impl LookupNormalizer for UpperInvariantLookupNormalizer {
	fn normalize_user_name(&self, user_name: &str) -> String {
		normalize(user_name)
	}

	fn normalize_email(&self, email: &str) -> String {
		normalize(email)
	}
}
