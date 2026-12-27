//! Fixtures shared by every backend. Each test binary supplies `crate::backend`.

use axum_identity::core::abstractions::identity_id::IdentityId;
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	Argon2PasswordHasher, IdentityOptions, SignInAttempt, SignInFailure, SignInManager,
	SignInResult, UserAccount, UserAccountManager,
};
use serde::{Deserialize, Serialize};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::pool::PoolOptions;
use sqlx::{Connection, Database, Decode, Encode, Pool, Type};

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

/// Turns two-factor on or off as `TwoFactorManager` does, with new stamps, but without an
/// authenticator. No public method can.
pub(crate) async fn set_two_factor(pool: &Pool<Db>, user: &mut UserAccount<String>, on: bool) {
	let new = |stamp: &Option<String>| format!("{}x", stamp.as_deref().unwrap());
	user.two_factor_enabled = on;
	user.security_stamp = Some(new(&user.security_stamp));
	user.concurrency_stamp = Some(new(&user.concurrency_stamp));
	let sql = format!(
		"UPDATE user_accounts SET two_factor_enabled = {on}, security_stamp = '{}', \
		 concurrency_stamp = '{}' WHERE id = '{}'",
		user.security_stamp.as_deref().unwrap(),
		user.concurrency_stamp.as_deref().unwrap(),
		user.id
	);
	let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(pool).await;
	assert_eq!(result.unwrap().rows_affected(), 1);
}

/// The way to use UUIDs: a type of the host that stores them as text.
#[allow(dead_code)] // Not every test binary needs it
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct UserId(uuid::Uuid);

impl std::fmt::Display for UserId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		self.0.fmt(f)
	}
}

impl IdentityId for UserId {
	fn generate() -> Self {
		Self(uuid::Uuid::new_v4())
	}
}

impl<DB: Database> Type<DB> for UserId
where
	String: Type<DB>,
{
	fn type_info() -> DB::TypeInfo {
		String::type_info()
	}

	fn compatible(ty: &DB::TypeInfo) -> bool {
		String::compatible(ty)
	}
}

impl<'q, DB: Database> Encode<'q, DB> for UserId
where
	String: Encode<'q, DB>,
{
	fn encode_by_ref(&self, buffer: &mut DB::ArgumentBuffer) -> Result<IsNull, BoxDynError> {
		self.to_string().encode(buffer)
	}
}

impl<'r, DB: Database> Decode<'r, DB> for UserId
where
	String: Decode<'r, DB>,
{
	fn decode(value: DB::ValueRef<'r>) -> Result<Self, BoxDynError> {
		Ok(Self(String::decode(value)?.parse()?))
	}
}

/// Gives up a call after each number of waits in turn. An answer sometimes arrives before anyone has
/// to wait for it, on every database, so how often a call waits is partly luck. That is why only
/// several calls in a row that finish show that there is nothing left to give up.
#[allow(dead_code)] // Not every test binary needs it
#[derive(Default)]
pub(crate) struct GiveUps {
	pub(crate) waits: usize,
	finished: usize,
}

#[allow(dead_code)]
impl GiveUps {
	pub(crate) fn done(&self) -> bool {
		self.finished == 5
	}

	pub(crate) async fn run<F: Future>(&mut self, call: F) {
		if give_up_after(self.waits, call).await {
			self.finished += 1;
		} else {
			self.finished = 0;
			self.waits += 1;
		}
	}
}

/// Drops the future when it has had to wait `waits` times. Returns whether it finished before that.
#[allow(dead_code)]
async fn give_up_after<F: Future>(waits: usize, future: F) -> bool {
	let mut future = std::pin::pin!(future);
	let mut waited = 0;
	std::future::poll_fn(|cx| {
		if waited == waits {
			return std::task::Poll::Ready(false);
		}
		if future.as_mut().poll(cx).is_ready() {
			return std::task::Poll::Ready(true);
		}
		waited += 1;
		if waited == waits {
			return std::task::Poll::Ready(false);
		}
		std::task::Poll::Pending
	})
	.await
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
