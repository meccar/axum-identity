use crate::core::config::PasswordOptions;
use crate::core::normalization::normalize;

/// What a [`PasswordValidator`] may know about the user who gets the password.
///
/// A name or address is `None` if the user has none, or if nobody said whose password it is, as in
/// [`TIdentityManager::validate_password`](crate::TIdentityManager::validate_password).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PasswordOwner<'a> {
	pub user_name: Option<&'a str>,
	pub email: Option<&'a str>,
}

/// Validates a new password. [`DefaultPasswordValidator`] applies [`PasswordOptions`], and
/// [`IdentityManager::with_password_validator`](crate::IdentityManager::with_password_validator)
/// adds your own, one or more.
///
/// It runs on the calling thread, so it must answer quickly: look into a list in memory, not into a
/// file or a remote service.
///
/// ```
/// use axum_identity::core::config::PasswordOptions;
/// use axum_identity::core::abstractions::security::{DefaultPasswordValidator, PasswordValidator};
///
/// let validator = DefaultPasswordValidator;
/// assert!(validator.validate("a few plain words", &PasswordOptions::default()).is_empty());
/// ```
pub trait PasswordValidator: Send + Sync {
	/// Returns policy errors for a plaintext password.
	fn validate(&self, password: &str, options: &PasswordOptions) -> Vec<String>;

	/// Like [`Self::validate`], for a check that needs to know the user. **The managers call only this
	/// one.** Unless you write your own, it calls [`Self::validate`]; if you do, call that yourself.
	fn validate_for(
		&self,
		password: &str,
		options: &PasswordOptions,
		_owner: PasswordOwner<'_>,
	) -> Vec<String> {
		self.validate(password, options)
	}
}

/// The default password policy validator. [`PasswordValidator::validate_for`] also refuses the user's
/// own name and email address, in upper or lower case.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultPasswordValidator;

impl PasswordValidator for DefaultPasswordValidator {
	fn validate(&self, password: &str, options: &PasswordOptions) -> Vec<String> {
		let mut failures = Vec::new();
		// Not the rest as well: it would take long for a very long one.
		if options.is_too_long(password) {
			return vec![format!(
				"password must contain at most {} characters",
				options.max_length
			)];
		}
		let length = password.chars().count();
		if length < options.required_length {
			failures.push(format!(
				"password must contain at least {} characters",
				options.required_length
			));
		}
		if options.require_digit && !password.chars().any(char::is_numeric) {
			failures.push("password must contain a digit".to_owned());
		}
		if options.require_lowercase && !password.chars().any(char::is_lowercase) {
			failures.push("password must contain a lowercase character".to_owned());
		}
		if options.require_uppercase && !password.chars().any(char::is_uppercase) {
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

	fn validate_for(
		&self,
		password: &str,
		options: &PasswordOptions,
		owner: PasswordOwner<'_>,
	) -> Vec<String> {
		let mut failures = self.validate(password, options);
		// One that is too long would take long to compare.
		if !options.is_too_long(password) {
			let password = normalize(password);
			let is_password = |text: Option<&str>| text.is_some_and(|t| normalize(t) == password);
			if is_password(owner.user_name) || is_password(owner.email) {
				failures.push("password must not be the user name or email address".to_owned());
			}
		}
		failures
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn failures(password: &str, options: &PasswordOptions) -> Vec<String> {
		DefaultPasswordValidator.validate(password, options)
	}

	#[test]
	fn the_default_asks_for_length_and_no_kinds_of_characters() {
		let options = PasswordOptions::default();
		for good in [
			"fifteen letters",
			"correct horse battery staple",
			"parola mea lunga",
			"\u{3042}\u{3044}\u{3046}\u{3048}\u{304a}\u{304b}\u{304d}\u{304f}\u{3051}\u{3053}\u{3055}\u{3057}\u{3059}\u{305b}\u{305d}",
		] {
			assert_eq!(failures(good, &options), Vec::<String>::new(), "{good}");
		}
		for bad in ["", "Strong1!Pass", "fourteen chars", "aaaaaaaaaaaaaaaaaaaa"] {
			assert_eq!(
				failures(bad, &options).len(),
				if bad.is_empty() { 2 } else { 1 },
				"{bad}"
			);
		}
	}

	#[test]
	fn the_name_and_address_of_the_user_are_refused() {
		let options = PasswordOptions::default();
		let owner = PasswordOwner {
			user_name: Some("alice-in-wonderland"),
			email: Some("alice.liddell@example.com"),
		};
		let refused = |password, owner| {
			let failures = DefaultPasswordValidator.validate_for(password, &options, owner);
			assert!(failures.len() <= 1, "{failures:?}");
			!failures.is_empty()
		};
		for bad in [
			"alice-in-wonderland",
			"Alice-In-WONDERLAND",
			" alice-in-wonderland ",
			"alice.liddell@example.com",
			"ALICE.LIDDELL@example.com",
		] {
			assert!(refused(bad, owner), "{bad}");
			assert!(!refused(bad, PasswordOwner::default()), "{bad}");
		}
		assert!(!refused("alice-in-wonderland 2", owner));
		// The reason is the length, not the name.
		let long = "a".repeat(200);
		let owner = PasswordOwner {
			user_name: Some(&long),
			email: None,
		};
		let failures = DefaultPasswordValidator.validate_for(&long, &options, owner);
		assert_eq!(failures.len(), 1);
		assert!(failures[0].contains("at most"), "{failures:?}");
	}

	#[test]
	fn length_counts_characters_and_has_exact_limits() {
		let options = PasswordOptions {
			required_length: 4,
			max_length: 6,
			required_unique_chars: 1,
			..Default::default()
		};
		// Two and four bytes each.
		for letter in ["a", "\u{e9}", "\u{1f511}"] {
			for (count, ok) in [(3, false), (4, true), (6, true), (7, false)] {
				let password = letter.repeat(count);
				assert_eq!(failures(&password, &options).is_empty(), ok, "{password}");
			}
		}
	}

	#[test]
	fn each_rule_can_be_turned_on_and_reports_itself() {
		let options = PasswordOptions {
			required_length: 8,
			require_digit: true,
			require_lowercase: true,
			require_uppercase: true,
			require_non_alphanumeric: true,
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
			let failures = failures(password, &options);
			assert_eq!(failures.len(), 1, "{password}: {failures:?}");
			assert!(failures[0].contains(expected), "{password}: {failures:?}");
		}
		// Letters outside ASCII have a case too.
		for good in ["Strong1!Pass", "\u{c9}t\u{e9}-2026-x\u{fc}"] {
			assert_eq!(failures(good, &options), Vec::<String>::new(), "{good}");
		}
	}
}
