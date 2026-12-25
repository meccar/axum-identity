use crate::core::config::PasswordOptions;

/// Validates passwords against the configured identity password policy.
///
/// ```
/// use axum_identity::core::config::PasswordOptions;
/// use axum_identity::core::abstractions::security::{DefaultPasswordValidator, PasswordValidator};
///
/// let validator = DefaultPasswordValidator;
/// assert!(validator.validate("Strong1!", &PasswordOptions::default()).is_empty());
/// ```
pub trait PasswordValidator: Send + Sync {
	/// Returns policy errors for a plaintext password.
	fn validate(&self, password: &str, options: &PasswordOptions) -> Vec<String>;
}

/// The default password policy validator.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultPasswordValidator;

impl PasswordValidator for DefaultPasswordValidator {
	fn validate(&self, password: &str, options: &PasswordOptions) -> Vec<String> {
		let mut failures = Vec::new();
		if password.len() < options.required_length {
			failures.push(format!(
				"password must contain at least {} characters",
				options.required_length
			));
		}
		if options.require_digit && !password.chars().any(char::is_numeric) {
			failures.push("password must contain a digit".to_owned());
		}
		if options.require_lowercase
			&& !password
				.chars()
				.any(|character| character.is_ascii_lowercase())
		{
			failures.push("password must contain a lowercase character".to_owned());
		}
		if options.require_uppercase
			&& !password
				.chars()
				.any(|character| character.is_ascii_uppercase())
		{
			failures.push("password must contain an uppercase character".to_owned());
		}
		if options.require_non_alphanumeric
			&& !password
				.chars()
				.any(|character| !character.is_alphanumeric())
		{
			failures.push("password must contain a non-alphanumeric character".to_owned());
		}
		let unique_chars = password
			.chars()
			.collect::<std::collections::HashSet<_>>()
			.len();
		if unique_chars < options.required_unique_chars {
			failures.push(format!(
				"password must contain at least {} unique characters",
				options.required_unique_chars
			));
		}
		failures
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn validator_reports_missing_password_requirements() {
		let options = PasswordOptions {
			required_length: 12,
			require_digit: true,
			require_lowercase: true,
			require_uppercase: true,
			require_non_alphanumeric: true,
			required_unique_chars: 5,
		};
		let failures = DefaultPasswordValidator.validate("abc", &options);
		assert_ne!(failures, Vec::<String>::new());
	}

	#[test]
	fn validator_reports_exactly_the_broken_rule() {
		let options = PasswordOptions {
			required_unique_chars: 5,
			..Default::default()
		};
		for (password, expected) in [
			("Aa1!bcd", "at least 8 characters"),
			("Strong!!Pass", "a digit"),
			("STRONG1!PASS", "a lowercase"),
			("strong1!pass", "an uppercase"),
			("Strong11Pass", "a non-alphanumeric"),
			("Aa1!Aa1!Aa1!", "at least 5 unique"),
		] {
			let failures = DefaultPasswordValidator.validate(password, &options);
			assert_eq!(failures.len(), 1, "{password}: {failures:?}");
			assert!(failures[0].contains(expected), "{password}: {failures:?}");
		}
	}

	#[test]
	fn validator_accepts_a_strong_password() {
		let failures =
			DefaultPasswordValidator.validate("Strong1!Pass", &PasswordOptions::default());
		assert!(failures.is_empty(), "{failures:?}");
	}
}
