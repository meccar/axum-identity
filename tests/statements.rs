//! Counts the SQL statements of refused sign-ins: each one more is time a stranger can measure
//! (SEC-3). And those of a request with a session, the most frequent operation. A program of its own, because `SQLx` reports statements to one logger per process.
#![cfg(feature = "sqlite")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	Argon2PasswordHasher, IdentityOptions, SessionAuthenticator, SignInFailure, SignInManager,
	SignInResult, TIdentityManager, UserAccount, UserAccountManager,
};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Sqlite, SqlitePool};
use tokio::runtime::Handle;

const PASSWORD: &str = "Strong1!Password";

static STATEMENTS: AtomicUsize = AtomicUsize::new(0);

struct Counter;

impl log::Log for Counter {
	fn enabled(&self, _: &log::Metadata<'_>) -> bool {
		true
	}

	fn log(&self, record: &log::Record<'_>) {
		if record.target() == "sqlx::query" {
			STATEMENTS.fetch_add(1, Ordering::SeqCst);
		}
	}

	fn flush(&self) {}
}

/// Runs a statement while the first password is being checked.
#[derive(Clone)]
struct MeddlingHasher {
	inner: Argon2PasswordHasher,
	change: Arc<Mutex<Option<(SqlitePool, &'static str)>>>,
}

impl PasswordHasher for MeddlingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		if let Some((pool, sql)) = self.change.lock().unwrap().take() {
			let change = sqlx::raw_sql(sql).execute(&pool);
			Handle::current().block_on(change).unwrap();
		}
		self.inner.verify_password(password, password_hash)
	}
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn every_refusal_takes_the_same_number_of_statements() {
	log::set_logger(&Counter).unwrap();
	log::set_max_level(log::LevelFilter::Trace);
	let pool = SqlitePoolOptions::new()
		.max_connections(1)
		.connect("sqlite::memory:")
		.await
		.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	let hasher = MeddlingHasher {
		inner: Argon2PasswordHasher::default(),
		change: Arc::default(),
	};
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_phone_number = true;
	let store = SqlUserAccountStore::<Sqlite, String>::new(pool.clone());
	let users = UserAccountManager::new(store);
	let sign_in = SignInManager::new(users, hasher.clone(), options);
	let users = sign_in.identity_manager();

	let mut cases = Vec::new();
	for (state, failure) in [
		("", SignInFailure::WrongPassword),
		("password_hash = NULL", SignInFailure::WrongPassword),
		(
			"password_hash = '$argon2id$v=19$broken'",
			SignInFailure::DamagedHash,
		),
		(
			"password_hash = '$pbkdf2$1$abc'",
			SignInFailure::DamagedHash,
		),
		(
			"password_hash = '$argon2id$v=19$m=2097152,t=9,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA'",
			SignInFailure::DamagedHash,
		),
		(
			"phone_number_confirmed = FALSE",
			SignInFailure::WrongPassword,
		),
		("lockout_end = 9999999999", SignInFailure::LockedOut),
		("auto_lockout_end = 9999999999", SignInFailure::LockedOut),
	] {
		cases.push((state, None, "alice", "wrong", failure));
	}
	cases.push(("", None, "nobody", "wrong", SignInFailure::UnknownUser));
	let endless = "x".repeat(100_000);
	cases.push(("", None, "alice", &endless, SignInFailure::WrongPassword));
	cases.push(("", None, "nobody", &endless, SignInFailure::UnknownUser));
	let locked = "lockout_end = 9999999999";
	cases.push((locked, None, "alice", PASSWORD, SignInFailure::LockedOut));
	// The user changes during the attempt. The right password must not take longer then either.
	let lock = Some("UPDATE user_accounts SET lockout_end = 9999999999");
	let guessed = Some("UPDATE user_accounts SET auto_lockout_end = 9999999999");
	let delete = Some("DELETE FROM user_accounts");
	for (change, wrong, right) in [
		(lock, SignInFailure::LockedOut, SignInFailure::LockedOut),
		(guessed, SignInFailure::LockedOut, SignInFailure::LockedOut),
		(
			delete,
			SignInFailure::WrongPassword,
			SignInFailure::UnknownUser,
		),
	] {
		cases.push(("", change, "alice", "wrong", wrong));
		cases.push(("", change, "alice", PASSWORD, right));
	}

	for (state, change, name, password, failure) in cases {
		let what = format!("{state} {change:?} {name} {password:.20}");
		sqlx::raw_sql("DELETE FROM user_accounts")
			.execute(&pool)
			.await
			.unwrap();
		let mut alice = UserAccount::<String>::create("alice");
		alice.phone_number = Some("555-0100".into());
		users.create(&mut alice, PASSWORD).await.unwrap();
		let confirmed = users.confirm_phone_number_without_proof(&mut alice).await;
		confirmed.unwrap();
		if !state.is_empty() {
			let sql = format!("UPDATE user_accounts SET {state}");
			sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
				.execute(&pool)
				.await
				.unwrap();
		}
		*hasher.change.lock().unwrap() = change.map(|sql| (pool.clone(), sql));
		STATEMENTS.store(0, Ordering::SeqCst);
		let attempt = sign_in.authenticate(name, password, true).await.unwrap();
		let statements = STATEMENTS.load(Ordering::SeqCst) - usize::from(change.is_some());
		assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{what}");
		assert_eq!(attempt.failure, Some(failure), "{what}");
		// Read the user, count the failure, and read the user again.
		assert_eq!(statements, 3, "{what}");
	}

	// Every request with a session pays for this.
	let mut bob = UserAccount::<String>::create("bob");
	bob.phone_number = Some("555-0101".into());
	users.create(&mut bob, PASSWORD).await.unwrap();
	let confirmed = users.confirm_phone_number_without_proof(&mut bob).await;
	confirmed.unwrap();
	let token = sign_in.create_session(&bob).await.unwrap();
	for (token, valid) in [(token.expose(), true), ("unknown", false)] {
		STATEMENTS.store(0, Ordering::SeqCst);
		let user = sign_in.authenticate_session(token).await.unwrap();
		assert_eq!(user.is_some(), valid);
		assert_eq!(STATEMENTS.load(Ordering::SeqCst), 1, "{token}");
	}
}
