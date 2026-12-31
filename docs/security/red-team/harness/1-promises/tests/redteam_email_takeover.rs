#![cfg(feature = "sqlite")]
//! Red-team A10, email-path sibling of RT-A10-1 — now a REGRESSION proof of the fix.
//!
//! BEFORE the fix, a thief holding only a fresh session (no password) could change the owner's address
//! (require_confirmed_email off) or issue an email-change token to an address of their own
//! (require_confirmed_email on), then drive a password reset to take the account over. That pre-fix
//! takeover is recorded in REDTEAM_A10_REPORT.md.
//!
//! AFTER the fix, change_email and generate_email_change_token take the current password. This test
//! asserts both are refused for a thief without it, with require_confirmed_email OFF and ON.
#![allow(clippy::all, clippy::pedantic)]

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SessionStart, SignInManager, TIdentityManager,
	UserAccount, UserAccountManager,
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
const WRONG: &str = "a password the thief does not know";

async fn fresh_app(
	require_confirmed_email: bool,
) -> (
	SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, PlainHasher>,
	String,
	String,
) {
	let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	let users = UserAccountManager::new(SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool));
	let mut opts = IdentityOptions::default();
	opts.sign_in.require_confirmed_email = require_confirmed_email;
	let sign_in = SignInManager::new(users, PlainHasher, opts);
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@owner.example".into());
	sign_in
		.identity_manager()
		.create(&mut alice, PW)
		.await
		.unwrap();
	sign_in
		.identity_manager()
		.confirm_email_without_proof(&mut alice)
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
	(sign_in, stolen.expose().to_owned(), user.id.clone())
}

/// require_confirmed_email OFF: change_email now refuses a thief without the password; the owner's
/// address does not move, so a reset still reaches the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stolen_session_cannot_change_email() {
	let (sign_in, stolen, uid) = fresh_app(false).await;
	let attacked = sign_in
		.change_email(&stolen, WRONG, "thief@attacker.example")
		.await;
	assert!(
		matches!(attacked, Err(IdentityError::PasswordMismatch)),
		"{attacked:?}"
	);
	let owner = sign_in
		.identity_manager()
		.find_by_id(&uid)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(
		owner.email.as_deref(),
		Some("alice@owner.example"),
		"address must not move"
	);
	// With the real password the owner can still change it.
	assert!(
		sign_in
			.change_email(&stolen, PW, "alice.new@owner.example")
			.await
			.is_ok()
	);
	println!(
		"BLOCKED (require_confirmed_email=false): a stolen session without the password cannot change the address"
	);
}

/// require_confirmed_email ON: generate_email_change_token now refuses a thief without the password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stolen_session_cannot_issue_email_change_token() {
	let (sign_in, stolen, _uid) = fresh_app(true).await;
	let attacked = sign_in
		.generate_email_change_token(&stolen, WRONG, "thief@attacker.example")
		.await;
	assert!(
		matches!(attacked, Err(IdentityError::PasswordMismatch)),
		"{attacked:?}"
	);
	// With the real password the owner can still start a change.
	assert!(
		sign_in
			.generate_email_change_token(&stolen, PW, "alice.new@owner.example")
			.await
			.is_ok()
	);
	println!(
		"BLOCKED (require_confirmed_email=true): a stolen session without the password cannot issue an email-change token"
	);
}
