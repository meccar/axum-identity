use serde::{Deserialize, Serialize};

/// All settings of the managers.
///
/// Reading them with serde fails for a key that does not exist, so that a spelling mistake cannot
/// leave a protection at its default without a word, and for values that [`Self::validate`] refuses.
///
/// - Keep them under a key of their own. With `#[serde(flatten)]`, a misspelt group such as `lockuot`
///   is not noticed.
/// - Never read them where an error does not count. A `#[serde(flatten)] Option<IdentityOptions>` is
///   then `None`, and an untagged enum becomes another variant: one mistake loses **all** settings.
/// - A group that is read alone, such as [`LockoutOptions`], is not validated.
///
/// ```
/// use axum_identity::IdentityOptions;
/// let read = serde_json::from_str::<IdentityOptions>;
/// assert!(read(r#"{"sign_in": {"require_confirmed_email": true}}"#).is_ok());
/// assert!(read(r#"{"sign_in": {"require_confirmed_mail": true}}"#).is_err());
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
// Not `remote = "Self"`: it adds a public method `deserialize`, which is found first and checks nothing.
#[serde(try_from = "UncheckedOptions")]
#[non_exhaustive]
pub struct IdentityOptions {
	pub password: PasswordOptions,
	pub lockout: LockoutOptions,
	pub user: UserOptions,
	pub sign_in: SignInOptions,
	pub token: TokenOptions,
	pub hashing: HashingOptions,
}

/// [`IdentityOptions`] as they were read. Private, so that nobody gets them unchecked.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct UncheckedOptions {
	password: PasswordOptions,
	lockout: LockoutOptions,
	user: UserOptions,
	sign_in: SignInOptions,
	token: TokenOptions,
	hashing: HashingOptions,
}

impl TryFrom<UncheckedOptions> for IdentityOptions {
	type Error = String;

	fn try_from(read: UncheckedOptions) -> Result<Self, String> {
		// Without `..`, so that a new setting cannot be forgotten.
		let options = Self {
			password: read.password,
			lockout: read.lockout,
			user: read.user,
			sign_in: read.sign_in,
			token: read.token,
			hashing: read.hashing,
		};
		options.validate()?;
		Ok(options)
	}
}

impl IdentityOptions {
	/// Finds values that switch a protection off without saying so, or that nobody could register
	/// with. Reading the options with serde does this too. The managers do not: call it when the
	/// application starts if you set options in code.
	///
	/// ```
	/// let mut options = axum_identity::IdentityOptions::default();
	/// options.lockout.default_lockout_secs = 0; // Not "for ever", but not at all
	/// assert!(options.validate().is_err());
	/// ```
	///
	/// It accepts what says what it does, such as `lockout.enabled = false`, and it does not judge how
	/// strict a value is.
	///
	/// # Errors
	/// Returns the name of the first such setting and what is wrong with it.
	pub fn validate(&self) -> Result<(), String> {
		let (password, lockout) = (&self.password, &self.lockout);
		let least = password.required_length.max(password.required_unique_chars);
		for (wrong, reason) in [
			(
				password.required_length == 0,
				"password.required_length is 0, which allows an empty password",
			),
			(
				password.max_length < least,
				"password.max_length is less than required_length or required_unique_chars, so no \
				 password is accepted",
			),
			(
				lockout.enabled && lockout.max_failed_attempts == 0,
				"lockout.max_failed_attempts is 0, which locks at the first failure. To turn lockout \
				 off, set lockout.enabled to false",
			),
			(
				lockout.enabled && lockout.default_lockout_secs == 0,
				"lockout.default_lockout_secs is 0, so nobody is ever locked out. To turn lockout off, \
				 set lockout.enabled to false",
			),
			(
				self.user.allowed_user_name_characters.is_empty(),
				"user.allowed_user_name_characters is empty, so no user name is accepted",
			),
		] {
			if wrong {
				return Err(reason.to_owned());
			}
		}
		Ok(())
	}
}

/// The rules for a new password. Signing in with an existing one never applies them.
///
/// The defaults follow NIST SP 800-63B-4: a password that is the only factor has at least 15
/// characters, and no kinds of characters are demanded, because people meet such demands in ways
/// that are easy to guess. Known bad passwords are not refused by themselves: see
/// [`IdentityManager::with_password_validator`](crate::IdentityManager::with_password_validator).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct PasswordOptions {
	/// The least number of characters (Unicode code points, not bytes).
	pub required_length: usize,
	/// The greatest number of characters. Keep it at 64 or more, so that passphrases fit.
	pub max_length: usize,
	pub require_digit: bool,
	/// A lower case letter of any script. Many scripts have none.
	pub require_lowercase: bool,
	/// An upper case letter of any script. Many scripts have none.
	pub require_uppercase: bool,
	pub require_non_alphanumeric: bool,
	/// The least number of different characters. It only stops passwords such as `aaaaaaaaaaaaaaa`.
	pub required_unique_chars: usize,
}

impl PasswordOptions {
	/// Whether it has more characters than allowed. Quick for a long text too.
	pub(crate) fn is_too_long(&self, password: &str) -> bool {
		password.chars().count() > self.max_length
	}
}

impl Default for PasswordOptions {
	fn default() -> Self {
		Self {
			required_length: 15,
			max_length: 128,
			require_digit: false,
			require_lowercase: false,
			require_uppercase: false,
			require_non_alphanumeric: false,
			required_unique_chars: 5,
		}
	}
}

/// When failed sign-ins lock an account, and for how long.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct LockoutOptions {
	/// Whether failed sign-ins can lock anyone out. An administrator's lockout always applies.
	pub enabled: bool,
	/// Whether `IdentityManager::create` turns lockout on for the new user.
	pub allowed_for_new_users: bool,
	/// The number of failures that starts a lockout. A very high one turns it off in effect.
	pub max_failed_attempts: u32,
	/// How long a lockout caused by failures lasts. Keep it short: anyone who knows a user name
	/// can cause one. Zero means no lockout at all, and [`IdentityOptions::validate`] refuses it.
	pub default_lockout_secs: u64,
}

impl Default for LockoutOptions {
	fn default() -> Self {
		Self {
			enabled: true,
			allowed_for_new_users: true,
			max_failed_attempts: 5,
			default_lockout_secs: 300,
		}
	}
}

/// What user names may look like.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct UserOptions {
	pub allowed_user_name_characters: String,
}

impl Default for UserOptions {
	fn default() -> Self {
		Self {
			allowed_user_name_characters:
				"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+".to_owned(),
		}
	}
}

/// What a user needs to sign in, apart from the password.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct SignInOptions {
	/// Only users with a confirmed email address can sign in. Those who are signed in can then change
	/// it only by proving the new one: `SignInManager::change_email` refuses, and
	/// `generate_email_change_token` with `confirm_email_change` takes its place.
	pub require_confirmed_email: bool,
	pub require_confirmed_phone_number: bool,
}

/// How long the credentials issued by this crate last.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct TokenOptions {
	/// Lifetime of a password reset token. Keep it short: it is as good as the password.
	pub password_reset_lifetime_secs: u64,
	/// Lifetime of a token that confirms an email address, the present one or a new one. A day by
	/// default.
	pub email_confirmation_lifetime_secs: u64,
	/// Lifetime of a token that confirms a phone number. 15 minutes by default.
	pub phone_confirmation_lifetime_secs: u64,
	/// Lifetime of a session, counted from sign-in. Using a session does not extend it.
	pub session_lifetime_secs: u64,
	/// Lifetime of a session started with `SessionStart::persistent`, for "stay signed in". 14 days by
	/// default.
	pub persistent_session_lifetime_secs: u64,
	/// How recently the user must have proved who they are, for something sensitive such as
	/// `SignInManager::change_email`, or `change_password` for a user with two-factor on. 5 minutes by
	/// default.
	pub fresh_proof_secs: u64,
	/// How long a session lasts without being used. Persistent sessions have no such limit. It never
	/// extends `session_lifetime_secs`, and can end up to a tenth early, because not every use is
	/// written to the database. Zero, the default, means no limit.
	///
	/// Set it only when every instance runs a version that knows it: older ones neither check nor
	/// extend it. It applies to sessions started afterwards. Those that have a limit keep it, and are
	/// no longer extended, if you set this back to zero.
	pub session_idle_secs: u64,
}

impl Default for TokenOptions {
	fn default() -> Self {
		Self {
			password_reset_lifetime_secs: 3600,
			email_confirmation_lifetime_secs: 24 * 3600,
			phone_confirmation_lifetime_secs: 900,
			session_lifetime_secs: 8 * 3600,
			persistent_session_lifetime_secs: 14 * 24 * 3600,
			fresh_proof_secs: 300,
			session_idle_secs: 0,
		}
	}
}

/// How much of the machine password hashing may use.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct HashingOptions {
	/// How many passwords one manager and its clones hash or check at the same time. Others wait
	/// for their turn. Each takes a processor core and, with the default Argon2 settings, 19 MiB.
	///
	/// The default is the number of cores available. Zero counts as one. The product of this and the
	/// memory of one hash is what a flood of sign-ins can take.
	pub max_concurrent: usize,
	/// How many more may wait for their turn. The next one fails at once with
	/// [`IdentityError::Busy`](crate::IdentityError::Busy), so that a flood of sign-ins cannot pile
	/// up requests without end. With zero, nothing waits.
	pub max_waiting: usize,
}

impl Default for HashingOptions {
	fn default() -> Self {
		Self {
			max_concurrent: std::thread::available_parallelism().map_or(1, usize::from),
			max_waiting: 256,
		}
	}
}

#[cfg(test)]
mod tests {
	use serde::Deserialize;
	use serde_json::json;

	use super::{IdentityOptions, PasswordOptions};
	use crate::Argon2Options;

	/// RT-702: `IdentityOptions::deserialize` used to be another function, without the check.
	#[test]
	fn no_way_through_serde_skips_the_check() {
		#[derive(Debug, Deserialize)]
		struct Settings {
			identity: Option<IdentityOptions>,
		}
		#[derive(Debug, Deserialize)]
		struct ByFunction {
			#[serde(rename = "identity", deserialize_with = "IdentityOptions::deserialize")]
			_identity: IdentityOptions,
		}

		for (options, name) in [
			(
				json!({"lockout": {"default_lockout_secs": 0}}),
				"default_lockout_secs",
			),
			(json!({"lockuot": {}}), "unknown field"),
		] {
			for error in [
				IdentityOptions::deserialize(&options).unwrap_err(),
				IdentityOptions::deserialize(options.clone()).unwrap_err(),
				Option::<IdentityOptions>::deserialize(&options).unwrap_err(),
				Vec::<IdentityOptions>::deserialize(json!([options])).unwrap_err(),
				Settings::deserialize(json!({"identity": options})).unwrap_err(),
				ByFunction::deserialize(json!({"identity": options})).unwrap_err(),
			] {
				assert!(error.to_string().contains(name), "{error}");
			}
		}
		let right = json!({"identity": {"lockout": {"default_lockout_secs": 60}}});
		let read = Settings::deserialize(right).unwrap().identity.unwrap();
		assert_eq!(read.lockout.default_lockout_secs, 60);
	}

	#[test]
	fn a_key_that_does_not_exist_is_an_error() {
		for wrong in [
			r#"{"signin": {}}"#,
			r#"{"password": {"min_length": 20}}"#,
			r#"{"lockout": {"max_failed_attemps": 3}}"#,
			r#"{"user": {"require_unique_mail": true}}"#,
			r#"{"sign_in": {"require_confirmed_mail": true}}"#,
			r#"{"token": {"session_lifetime": 60}}"#,
			r#"{"hashing": {"max_concurent": 2}}"#,
		] {
			let error = serde_json::from_str::<IdentityOptions>(wrong).unwrap_err();
			assert!(error.to_string().contains("unknown field"), "{error}");
		}
		let error = serde_json::from_str::<Argon2Options>(r#"{"memory_kb": 65536}"#).unwrap_err();
		assert!(error.to_string().contains("unknown field"), "{error}");
	}

	#[test]
	fn options_survive_being_written_and_read() {
		let read = |text: &str| serde_json::from_str::<IdentityOptions>(text).unwrap();
		let mut options = read(r#"{"lockout": {"max_failed_attempts": 3}}"#);
		assert_eq!(options.lockout.max_failed_attempts, 3);
		assert_eq!(options.lockout.default_lockout_secs, 300);
		options.token.session_idle_secs = 60;
		let text = serde_json::to_string(&options).unwrap();
		assert_eq!(format!("{:?}", read(&text)), format!("{options:?}"));
	}

	#[test]
	fn values_that_switch_something_off_unnoticed_are_refused() {
		type Change = fn(&mut IdentityOptions);
		IdentityOptions::default().validate().unwrap();
		let wrong: [(&str, Change); 6] = [
			("required_length", |o| o.password.required_length = 0),
			("max_length", |o| o.password.max_length = 14),
			("max_length", |o| o.password.required_unique_chars = 129),
			("max_failed_attempts", |o| o.lockout.max_failed_attempts = 0),
			("default_lockout_secs", |o| {
				o.lockout.default_lockout_secs = 0;
			}),
			("allowed_user_name_characters", |o| {
				o.user.allowed_user_name_characters.clear();
			}),
		];
		for (name, change) in wrong {
			let mut options = IdentityOptions::default();
			change(&mut options);
			assert!(options.validate().unwrap_err().contains(name), "{name}");
			// The same from a file.
			let text = serde_json::to_string(&options).unwrap();
			let error = serde_json::from_str::<IdentityOptions>(&text).unwrap_err();
			assert!(error.to_string().contains(name), "{error}");
		}
		// On purpose.
		let allowed: [Change; 3] = [
			|o| {
				o.lockout.enabled = false;
				o.lockout.default_lockout_secs = 0;
			},
			|o| o.password.max_length = o.password.required_length,
			|o| o.password.max_length = usize::MAX,
		];
		for change in allowed {
			let mut options = IdentityOptions::default();
			change(&mut options);
			options.validate().unwrap();
		}
	}

	#[test]
	fn length_counts_characters() {
		let options = PasswordOptions {
			max_length: 2,
			..Default::default()
		};
		assert!(!options.is_too_long("\u{1f511}\u{1f511}"));
		assert!(options.is_too_long("abc"));
	}
}
