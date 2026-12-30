//! Secrets must not appear in debug output or logs (SEC-4). That entities cannot be serialized is
//! checked by the documentation examples of `UserAccount` and `UserToken`.

use std::sync::{Mutex, Once};

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::user_token_store::UserTokenStore;
use axum_identity::infra::stores::SqlUserTokenStore;
use axum_identity::{TIdentityManager, UserAccount, UserProfile, UserToken};

use crate::common::{OTHER_PASSWORD, PASSWORD, db, migrated, sign_in};

static LOG: Mutex<String> = Mutex::new(String::new());

/// Keeps everything `SQLx` logs. The other tests of this binary write to it too.
struct Capture;

impl log::Log for Capture {
	fn enabled(&self, _: &log::Metadata<'_>) -> bool {
		true
	}

	fn log(&self, record: &log::Record<'_>) {
		let mut log = LOG.lock().unwrap();
		log.push_str(&record.args().to_string());
		log.push('\n');
	}

	fn flush(&self) {}
}

fn assert_absent(text: &str, secrets: &[&str]) {
	for secret in secrets {
		assert_ne!(*secret, "");
		assert!(!text.contains(secret), "leaked {secret}");
	}
}

fn capture_logs() {
	static INSTALL: Once = Once::new();
	INSTALL.call_once(|| {
		log::set_logger(&Capture).unwrap();
		log::set_max_level(log::LevelFilter::Trace);
	});
}

#[tokio::test]
async fn secrets_do_not_reach_debug_output_or_logs() {
	capture_logs();
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let old = alice.clone();
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let signed_in = sign_in.find_session_user(session.expose()).await.unwrap();
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	let stored = UserToken::create(
		alice.id.clone(),
		"provider".into(),
		"refresh_token".into(),
		"refresh-token-value",
	);
	let tokens = SqlUserTokenStore::<_, String>::new(db.pool.clone());
	for _ in 0..2 {
		tokens.set_token(&stored).await.unwrap();
	}
	tokens.create(&stored).await.unwrap_err();
	users
		.reset_password(&mut alice, reset.expose(), OTHER_PASSWORD)
		.await
		.unwrap();

	let secrets = [
		PASSWORD,
		OTHER_PASSWORD,
		session.expose(),
		reset.expose(),
		old.password_hash.as_deref().unwrap(),
		old.security_stamp.as_deref().unwrap(),
		alice.password_hash.as_deref().unwrap(),
		alice.security_stamp.as_deref().unwrap(),
		"refresh-token-value",
	];
	let debug = format!(
		"{old:#?} {alice:?} {accepted:?} {signed_in:?} {session:?} {reset:?} {stored:?} {sign_in:?}"
	);
	assert!(debug.contains("alice") && debug.contains("refresh_token"));
	assert!(debug.contains("[redacted]"));
	assert_absent(&debug, &secrets);

	let log = LOG.lock().unwrap().clone();
	for statement in [
		"INSERT INTO security_tokens",
		"UPDATE user_accounts",
		"user_tokens",
	] {
		assert!(log.contains(statement), "SQLx logs its statements");
	}
	assert_absent(&log, &secrets);
}

#[test]
fn a_profile_holds_no_secrets() {
	let mut alice = crate::common::full_user("alice");
	alice.password_hash = Some("hash-value".into());
	alice.security_stamp = Some("security-stamp-value".into());
	alice.concurrency_stamp = Some("concurrency-stamp-value".into());
	let json = serde_json::to_value(UserProfile::from(&alice)).unwrap();
	assert_eq!(
		json,
		serde_json::json!({
			"id": alice.id,
			"user_name": "alice",
			"email": "alice@example.com",
			"email_confirmed": true,
			"phone_number": "555-0100",
			"phone_number_confirmed": true,
			"two_factor_enabled": true,
		})
	);
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn two_factor_secrets_do_not_reach_debug_output_or_logs() {
	use axum_identity::infra::security::totp::{code_at, step_at};
	use axum_identity::{AuthMethod, SecondFactor, SecretKeys, SessionStart, TwoFactorManager};

	capture_logs();
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	let key = SecretKeys::generate_key();
	let keys = SecretKeys::new("key", &key).unwrap();
	let shown_keys = format!("{keys:?}");
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "Example");
	let start = SessionStart::new([AuthMethod::Password]);
	let first = sign_in.create_session_with(&alice, start).await.unwrap();
	let enrollment = two_factor
		.begin_enrollment(first.expose(), PASSWORD, None)
		.await;
	let enrollment = enrollment.unwrap();
	let stored: String = sqlx::query_scalar("SELECT pending_secret FROM user_totp")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	let secret = decode_base32(enrollment.secret.expose());
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let code = code_at(&secret, step_at(i64::try_from(now).unwrap()));
	let enabled = two_factor.confirm_enrollment(first.expose(), &code).await;
	let enabled = enabled.unwrap();
	let attempt = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	let challenge = two_factor
		.start_challenge(&attempt.needs_second_factor.unwrap())
		.await;
	let challenge = challenge.unwrap();
	let recovery = enabled.recovery_codes[0].expose();
	let factor = SecondFactor::RecoveryCode(recovery);
	let shown_factor = format!("{factor:?} {:?}", SecondFactor::Code(&code));
	let done = two_factor
		.complete_sign_in(challenge.expose(), factor, false)
		.await
		.unwrap();

	// Checked here only: a log full of times can contain any six digits by chance.
	assert_absent(&shown_factor, &[&code]);
	let secrets = [
		enrollment.secret.expose(),
		enrollment.link.expose(),
		&stored,
		recovery,
		enabled.recovery_codes[1].expose(),
		enabled.session.expose(),
		challenge.expose(),
		done.session.as_ref().unwrap().expose(),
	];
	assert_eq!(shown_keys, "SecretKeys[\"key\"]");
	let debug = format!(
		"{shown_keys} {shown_factor} {enrollment:?} {enabled:?} {challenge:?} {done:?} {two_factor:?}"
	);
	assert_absent(&debug, &secrets);
	let log = LOG.lock().unwrap().clone();
	assert!(log.contains("user_totp") && log.contains("user_recovery_codes"));
	assert_absent(&log, &secrets);
}

#[cfg(feature = "mfa")]
fn decode_base32(text: &str) -> Vec<u8> {
	let (mut bits, mut length, mut bytes) = (0_u32, 0, Vec::new());
	for c in text.chars() {
		let value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(c).unwrap();
		bits = bits << 5 | u32::try_from(value).unwrap();
		length += 5;
		if length >= 8 {
			length -= 8;
			bytes.push(((bits >> length) & 0xff) as u8);
		}
	}
	bytes
}
