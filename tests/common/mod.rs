//! Fixtures shared by every backend. Each test binary supplies `crate::backend`.

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	Argon2PasswordHasher, IdentityOptions, SignInAttempt, SignInFailure, SignInManager,
	SignInResult, UserAccount, UserAccountManager,
};
use sqlx::pool::PoolOptions;
use sqlx::{Connection, Database, Pool};

use crate::backend::Db;

pub(crate) type ConnectOptions = <<Db as Database>::Connection as Connection>::Options;
pub(crate) type Users = SqlUserAccountStore<Db, String>;
pub(crate) type SignIn = SignInManager<String, Users, FastHasher>;

pub(crate) const PASSWORD: &str = "Strong1!Password";
pub(crate) const OTHER_PASSWORD: &str = "Other2?Password";

/// A database that belongs to one test and is removed when dropped, even after a panic.
pub(crate) struct TestDb {
	pub(crate) pool: Pool<Db>,
	options: ConnectOptions,
	cleanup: Option<Box<dyn FnOnce() + Send>>,
}

impl TestDb {
	pub(crate) async fn new(
		options: ConnectOptions,
		cleanup: impl FnOnce() + Send + 'static,
	) -> Self {
		let cleanup: Option<Box<dyn FnOnce() + Send>> = Some(Box::new(cleanup));
		Self {
			pool: connect(options.clone()).await,
			options,
			cleanup,
		}
	}

	/// Opens an independent pool on the same database, like a second application instance.
	pub(crate) async fn second_pool(&self) -> Pool<Db> {
		connect(self.options.clone()).await
	}
}

impl Drop for TestDb {
	fn drop(&mut self) {
		if let Some(cleanup) = self.cleanup.take() {
			// A thread of its own, because cleanup may need a runtime and this one is busy.
			let _ = std::thread::spawn(cleanup).join();
		}
	}
}

async fn connect(options: ConnectOptions) -> Pool<Db> {
	PoolOptions::new()
		.max_connections(4)
		.connect_with(options)
		.await
		.expect("connect to the test database")
}

/// Reads a server URL, or returns `None` to skip. With `REQUIRE_DB_TESTS=1` it panics instead.
#[allow(dead_code)] // SQLite needs no server
pub(crate) fn server_url(variable: &str) -> Option<String> {
	match std::env::var(variable) {
		Ok(url) if !url.is_empty() => Some(url),
		_ if std::env::var("REQUIRE_DB_TESTS").is_ok_and(|value| value == "1") => {
			panic!("REQUIRE_DB_TESTS=1 but {variable} is not set")
		}
		_ => {
			eprintln!("NOT RUN: {variable} is not set");
			None
		}
	}
}

/// A migrated database, or `None` when the backend is not available.
pub(crate) async fn migrated() -> Option<TestDb> {
	let db = crate::backend::empty().await?;
	axum_identity::migrate(&db.pool).await.expect("migrate");
	Some(db)
}

/// Argon2id with settings that keep the tests fast, and that `Argon2PasswordHasher` refuses. Never
/// use such a hasher for real passwords.
#[derive(Debug, Clone)]
pub(crate) struct FastHasher {
	memory_kib: u32,
}

impl PasswordHasher for FastHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		use argon2::password_hash::{SaltString, rand_core::OsRng};
		let params = argon2::Params::new(self.memory_kib, 1, 1, None).expect("valid settings");
		let argon2 =
			argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
		let salt = SaltString::generate(&mut OsRng);
		argon2::PasswordHasher::hash_password(&argon2, password.as_bytes(), &salt)
			.map(|hash| hash.to_string())
			.map_err(|error| error.to_string())
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		// The settings of the hash decide how long this takes, not those of the hasher.
		let result = Argon2PasswordHasher::default().verify_password(password, password_hash)?;
		if password_hash.contains(&format!("$m={},t=1,p=1$", self.memory_kib))
			&& result == PasswordVerificationResult::SuccessRehashNeeded
		{
			return Ok(PasswordVerificationResult::Success);
		}
		Ok(result)
	}
}

pub(crate) fn fast_hasher() -> FastHasher {
	FastHasher { memory_kib: 16 }
}

/// Its hashes are weaker than those of [`fast_hasher`], which therefore replaces them.
#[allow(dead_code)]
pub(crate) fn outdated_hasher() -> FastHasher {
	FastHasher { memory_kib: 8 }
}

pub(crate) fn sign_in_with(pool: &Pool<Db>, options: IdentityOptions) -> SignIn {
	let users = UserAccountManager::new(Users::new(pool.clone()));
	SignInManager::new(users, fast_hasher(), options)
}

pub(crate) fn sign_in(pool: &Pool<Db>) -> SignIn {
	sign_in_with(pool, IdentityOptions::default())
}

/// What happened in an attempt, with a lockout as `LockedOut`. The caller must not be told about a
/// lockout, so this also checks that `result` hides it.
pub(crate) fn real_result(attempt: &SignInAttempt<String>) -> SignInResult {
	assert_ne!(attempt.result, SignInResult::LockedOut);
	if attempt.failure == Some(SignInFailure::LockedOut) {
		assert_eq!(attempt.result, SignInResult::InvalidCredentials);
		return SignInResult::LockedOut;
	}
	attempt.result
}

/// A user with every column set, except `lockout_end`.
pub(crate) fn full_user(name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.normalized_user_name = Some(name.to_uppercase());
	user.email = Some(format!("{name}@example.com"));
	user.normalized_email = Some(format!("{name}@example.com").to_uppercase());
	user.email_confirmed = true;
	user.password_hash = Some("hash".into());
	user.security_stamp = Some("security".into());
	user.concurrency_stamp = Some("concurrency".into());
	user.phone_number = Some("555-0100".into());
	user.phone_number_confirmed = true;
	user.two_factor_enabled = true;
	user.lockout_enabled = true;
	user.access_failed_count = 3;
	user
}

/// Unwraps the database for a test, or ends the test when the backend is not available.
macro_rules! db {
	($source:expr) => {
		match $source.await {
			Some(db) => db,
			None => return,
		}
	};
}
pub(crate) use db;
