//! Fixtures shared by every backend. Each test binary supplies `crate::backend`.

use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	Argon2Options, Argon2PasswordHasher, IdentityOptions, SignInAttempt, SignInFailure,
	SignInManager, SignInResult, UserAccount, UserAccountManager,
};
use sqlx::pool::PoolOptions;
use sqlx::{Connection, Database, Pool};

use crate::backend::Db;

pub(crate) type ConnectOptions = <<Db as Database>::Connection as Connection>::Options;
pub(crate) type Users = SqlUserAccountStore<Db, String>;
pub(crate) type SignIn = SignInManager<String, Users, Argon2PasswordHasher>;

pub(crate) const PASSWORD: &str = "Strong1!Pass";
pub(crate) const OTHER_PASSWORD: &str = "Other2?Pass";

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

/// Argon2 settings that keep the tests fast. Never use them for real passwords.
pub(crate) fn fast_hasher() -> Argon2PasswordHasher {
	let mut options = Argon2Options::default();
	options.memory_kib = 8;
	options.iterations = 1;
	Argon2PasswordHasher::new(options).expect("valid Argon2 options")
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
