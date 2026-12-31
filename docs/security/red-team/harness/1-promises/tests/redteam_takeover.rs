#![cfg(all(feature = "sqlite", feature = "mfa"))]
//! Red-team A10, Promise 1 — now a REGRESSION proof of the fix.
//!
//! BEFORE the fix, a thief holding only a *fresh* session cookie (no password) could enrol two-factor,
//! rotate the security stamp, lock the owner out and block change_password. That pre-fix takeover, with
//! its captured output on SQLite, PostgreSQL and MySQL, is recorded in REDTEAM_A10_REPORT.md.
//!
//! AFTER the fix, begin_enrollment takes the current password. This test asserts the thief's enrolment
//! is refused on all three backends and the owner keeps control of their password.
#![allow(clippy::all, clippy::pedantic)]

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecretKeys, SessionStart, SignInManager,
	TIdentityManager, TwoFactorManager, UserAccount, UserAccountManager,
};
use sqlx::SqlitePool;

#[derive(Debug, Clone)]
struct PlainHasher;
impl PasswordHasher for PlainHasher {
	fn hash_password(&self, p: &str) -> Result<String, String> {
		Ok(format!("plain${p}"))
	}
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		Ok(if h == format!("plain${p}") {
			PasswordVerificationResult::Success
		} else {
			PasswordVerificationResult::Failed
		})
	}
}

const PW: &str = "correct horse battery staple";

/// The decisive check, generic over backend: a stolen fresh session with no password cannot enrol
/// two-factor, and the owner keeps control.
macro_rules! blocked_core {
	($db:ty, $pool:expr, $label:expr) => {{
		let pool = $pool;
		axum_identity::migrate(&pool).await.unwrap();
		let users = UserAccountManager::new(SqlUserAccountStore::<$db, String>::new(pool.clone()));
		let sign_in = SignInManager::new(users, PlainHasher, IdentityOptions::default());
		let keys = SecretKeys::new("example", &SecretKeys::generate_key()).unwrap();
		let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "Red team");
		let mut alice = UserAccount::<String>::create("alice");
		alice.email = Some("alice@example.com".into());
		sign_in
			.identity_manager()
			.create(&mut alice, PW)
			.await
			.unwrap();
		let user = sign_in
			.authenticate("alice", PW, true)
			.await
			.unwrap()
			.user
			.unwrap();
		let stolen = sign_in
			.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
			.await
			.unwrap();
		let stolen = stolen.expose().to_owned();

		// The thief holds the session but not the password. Enrolment refuses.
		let attacked = two_factor
			.begin_enrollment(&stolen, "a password the thief does not know", None)
			.await;
		assert!(
			matches!(attacked, Err(IdentityError::PasswordMismatch)),
			"[{}] {attacked:?}",
			$label
		);

		// The owner is not locked out: two-factor is still off and the owner still controls the password.
		let reloaded = sign_in
			.identity_manager()
			.find_by_id(&user.id)
			.await
			.unwrap()
			.unwrap();
		assert!(!reloaded.two_factor_enabled, "[{}]", $label);
		let changed = sign_in
			.change_password(&stolen, PW, "a new strong passphrase 123")
			.await;
		assert!(
			changed.is_ok(),
			"[{}] owner keeps control: {changed:?}",
			$label
		);
		println!(
			"[{}] TAKEOVER BLOCKED: stolen session without the password cannot enrol two-factor",
			$label
		);
		pool.close().await;
	}};
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_stolen_session_cannot_enrol_2fa_or_lock_out_owner() {
	let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
	blocked_core!(sqlx::Sqlite, pool, "sqlite");
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_takeover() {
	let Ok(url) = std::env::var("TEST_POSTGRES_URL") else {
		eprintln!("NOT RUN: TEST_POSTGRES_URL");
		return;
	};
	let pool = sqlx::postgres::PgPoolOptions::new()
		.max_connections(4)
		.connect(&url)
		.await
		.unwrap();
	sqlx::query("DROP SCHEMA public CASCADE")
		.execute(&pool)
		.await
		.unwrap();
	sqlx::query("CREATE SCHEMA public")
		.execute(&pool)
		.await
		.unwrap();
	blocked_core!(sqlx::Postgres, pool, "postgres");
}

#[cfg(feature = "mysql")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mysql_takeover() {
	let Ok(url) = std::env::var("TEST_MYSQL_URL") else {
		eprintln!("NOT RUN: TEST_MYSQL_URL");
		return;
	};
	let pool = sqlx::mysql::MySqlPoolOptions::new()
		.max_connections(4)
		.connect(&url)
		.await
		.unwrap();
	sqlx::query("SET FOREIGN_KEY_CHECKS=0")
		.execute(&pool)
		.await
		.unwrap();
	for tbl in [
		"user_recovery_codes",
		"user_totp",
		"security_tokens",
		"user_claims",
		"user_logins",
		"user_roles",
		"user_tokens",
		"roles",
		"user_accounts",
		"_sqlx_identity_migrations",
	] {
		let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE IF EXISTS {tbl}")))
			.execute(&pool)
			.await;
	}
	sqlx::query("SET FOREIGN_KEY_CHECKS=1")
		.execute(&pool)
		.await
		.unwrap();
	blocked_core!(sqlx::MySql, pool, "mysql");
}
