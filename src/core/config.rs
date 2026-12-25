use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DatabaseProvider {
	#[default]
	Sqlite,
	Postgres,
	MySql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IdentityIdType {
	#[default]
	String,
	Int64,
	Uuid,
}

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
	pub auto_migrate: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PasswordOptions {
	pub required_length: usize,
	pub require_digit: bool,
	pub require_lowercase: bool,
	pub require_uppercase: bool,
	pub require_non_alphanumeric: bool,
	pub required_unique_chars: usize,
}

impl Default for PasswordOptions {
	fn default() -> Self {
		Self {
			required_length: 8,
			require_digit: true,
			require_lowercase: true,
			require_uppercase: true,
			require_non_alphanumeric: true,
			required_unique_chars: 1,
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
	/// Lifetime of a session, counted from sign-in. Using a session does not extend it.
	pub session_lifetime_secs: u64,
	/// How long a session lasts without being used. It never extends `session_lifetime_secs`, and
	/// can end up to a tenth early, because not every use is written to the database. Zero, the
	/// default, means no limit.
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
			session_lifetime_secs: 8 * 3600,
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
	/// The default is the number of cores available. Zero counts as one.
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
