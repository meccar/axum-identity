use serde::{Deserialize, Serialize};

/// Not used by the crate yet: the store type chooses the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DatabaseProvider {
	#[default]
	Sqlite,
	Postgres,
	MySql,
}

/// Not used by the crate yet: the type parameter `TId` chooses the ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IdentityIdType {
	#[default]
	String,
	Int64,
	Uuid,
}

/// Not used by the crate yet. It changes nothing: see [`IdentityOptions`] for the settings that do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IdentityConfig {
	pub database_provider: DatabaseProvider,
	pub id_type: IdentityIdType,
}

impl IdentityConfig {
	#[must_use]
	pub fn sqlite() -> Self {
		Self {
			database_provider: DatabaseProvider::Sqlite,
			id_type: IdentityIdType::String,
		}
	}

	#[must_use]
	pub fn postgres() -> Self {
		Self {
			database_provider: DatabaseProvider::Postgres,
			id_type: IdentityIdType::String,
		}
	}

	#[must_use]
	pub fn mysql() -> Self {
		Self {
			database_provider: DatabaseProvider::MySql,
			id_type: IdentityIdType::String,
		}
	}

	#[must_use]
	pub fn with_database_provider(mut self, database_provider: DatabaseProvider) -> Self {
		self.database_provider = database_provider;
		self
	}

	#[must_use]
	pub fn with_id_type(mut self, id_type: IdentityIdType) -> Self {
		self.id_type = id_type;
		self
	}
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
#[non_exhaustive]
pub struct IdentityOptions {
	pub password: PasswordOptions,
	pub lockout: LockoutOptions,
	pub user: UserOptions,
	pub sign_in: SignInOptions,
	pub token: TokenOptions,
	pub hashing: HashingOptions,
	/// Has no effect yet. Call `migrate` when the application is deployed.
	pub auto_migrate: bool,
}

/// The rules for a new password. Signing in with an existing one never applies them.
///
/// The defaults follow NIST SP 800-63B-4: a password that is the only factor has at least 15
/// characters, and no kinds of characters are demanded, because people meet such demands in ways
/// that are easy to guess. Known bad passwords are not refused by themselves: see
/// [`IdentityManager::with_password_validator`](crate::IdentityManager::with_password_validator).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LockoutOptions {
	/// Whether failed sign-ins can lock anyone out. An administrator's lockout always applies.
	pub enabled: bool,
	/// Whether `IdentityManager::create` turns lockout on for the new user.
	pub allowed_for_new_users: bool,
	/// The number of failures that starts a lockout.
	pub max_failed_attempts: u32,
	/// How long a lockout caused by failures lasts. Keep it short: anyone who knows a user name
	/// can cause one.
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct UserOptions {
	pub require_unique_email: bool,
	pub allowed_user_name_characters: String,
}

impl Default for UserOptions {
	fn default() -> Self {
		Self {
			require_unique_email: true,
			allowed_user_name_characters:
				"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+".to_owned(),
		}
	}
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
#[non_exhaustive]
pub struct SignInOptions {
	pub require_confirmed_email: bool,
	pub require_confirmed_phone_number: bool,
}

/// How long the credentials issued by this crate last.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct TokenOptions {
	/// Lifetime of a password reset token. Keep it short: it is as good as the password.
	pub password_reset_lifetime_secs: u64,
	/// Lifetime of a token that confirms an email address. A day by default.
	pub email_confirmation_lifetime_secs: u64,
	/// Lifetime of a token that confirms a phone number. 15 minutes by default.
	pub phone_confirmation_lifetime_secs: u64,
	/// Lifetime of a session, counted from sign-in. Using a session does not extend it.
	pub session_lifetime_secs: u64,
	/// Lifetime of a session started with `SessionStart::persistent`, for "stay signed in". 14 days by
	/// default.
	pub persistent_session_lifetime_secs: u64,
	/// How recently the user must have proved who they are, for something sensitive such as
	/// `SignInManager::change_email`. 5 minutes by default.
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
#[serde(default)]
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
