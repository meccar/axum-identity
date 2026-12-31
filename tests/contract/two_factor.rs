//! Authenticator apps and recovery codes: signing in, setting up, and the limits on guessing.

use std::time::{SystemTime, UNIX_EPOCH};

use axum_identity::core::abstractions::security_token_store::{
	Contact, ContactConfirmation, SecurityTokenStore,
};
use axum_identity::core::abstractions::session_store::{
	IdleExtension, NewSession, SessionEmailChange, SessionPasswordChange, SessionRenewal,
	SessionStore,
};
use axum_identity::core::abstractions::two_factor_store::{
	AcceptedCode, AuthenticatorConfirmation, ChallengeCompletion, CodeLimits, NewRecoveryCodes,
	PendingSecret, SessionChange, TwoFactorRemoval, TwoFactorStore,
};
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::{
	AuthMethod, Enrollment, IdentityError, IdentityOptions, Policy, SecondFactor, SecretKeyError,
	SecretKeys, SecretProtector, SecretToken, SessionAuthenticator, SessionInfo, SessionStart,
	SignInResult, TIdentityManager, TwoFactorFailure, TwoFactorManager, UserAccount,
};
use tokio::task::JoinSet;

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, migrated, set_two_factor,
	sign_in, sign_in_with,
};

type TwoFactor = TwoFactorManager<String, Users, SecretKeys, FastHasher>;

fn key(first: u8) -> [u8; 32] {
	let mut key = [7; 32];
	key[0] = first;
	key
}

fn with_keys(sign_in: &SignIn, keys: SecretKeys) -> TwoFactor {
	TwoFactorManager::new(sign_in.clone(), keys, "Test App")
}

pub(super) fn two_factor(sign_in: &SignIn) -> TwoFactor {
	with_keys(sign_in, SecretKeys::new("a", &key(1)).unwrap())
}

fn now() -> i64 {
	let now = SystemTime::now().duration_since(UNIX_EPOCH);
	i64::try_from(now.unwrap().as_secs()).unwrap()
}

/// What a user has at home.
pub(super) struct Device {
	secret: Vec<u8>,
	pub(super) recovery_codes: Vec<SecretToken>,
}

impl Device {
	/// Reads the secret as an app does.
	pub(super) fn new(enrollment: &Enrollment) -> Self {
		let mut secret = Vec::new();
		let (mut bits, mut count) = (0_u32, 0);
		for c in enrollment.secret.expose().bytes() {
			let value = match c {
				b'A'..=b'Z' => c - b'A',
				b'2'..=b'7' => c - b'2' + 26,
				_ => panic!("no Base32"),
			};
			bits = (bits << 5) | u32::from(value);
			count += 5;
			if count >= 8 {
				count -= 8;
				secret.push((bits >> count).to_le_bytes()[0]);
				bits &= (1 << count) - 1;
			}
		}
		Self {
			secret,
			recovery_codes: Vec::new(),
		}
	}

	pub(super) fn code(&self) -> String {
		code_at(&self.secret, step_at(now()))
	}

	/// One that is not valid now or soon.
	fn wrong(&self) -> String {
		let step = step_at(now());
		let near: Vec<_> = (step - 3..=step + 9)
			.map(|step| code_at(&self.secret, step))
			.collect();
		let mut candidates = (0..100).map(|i| format!("{i:06}"));
		candidates.find(|code| !near.contains(code)).unwrap()
	}
}

async fn run(db: &TestDb, sql: impl Into<String>) {
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
		.execute(&db.pool)
		.await
		.unwrap();
}

/// Lets the current code work again, instead of waiting 30 seconds.
async fn forget_step(db: &TestDb) {
	run(db, "UPDATE user_totp SET last_used_step = NULL").await;
}

async fn end_pause(db: &TestDb) {
	run(
		db,
		"UPDATE user_totp SET retry_after = 1 WHERE retry_after IS NOT NULL",
	)
	.await;
}

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

async fn start(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let start = SessionStart::new([AuthMethod::Password]);
	sign_in.create_session_with(user, start).await.unwrap()
}

/// Registers a user, turns two-factor on, and returns the session too.
pub(super) async fn enroll(
	db: &TestDb,
	sign_in: &SignIn,
	name: &str,
) -> (UserAccount<String>, Device, SecretToken) {
	let user = register(sign_in, name).await;
	let two_factor = two_factor(sign_in);
	let session = start(sign_in, &user).await;
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	let mut device = Device::new(&enrollment.unwrap());
	let enabled = two_factor
		.confirm_enrollment(session.expose(), &device.code())
		.await
		.unwrap();
	device.recovery_codes = enabled.recovery_codes;
	forget_step(db).await;
	(reload(sign_in, &user).await, device, enabled.session)
}

async fn reload(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let user = sign_in.identity_manager().find_by_id(&user.id).await;
	user.unwrap().unwrap()
}

/// The first step of a sign-in.
pub(super) async fn challenge(sign_in: &SignIn, name: &str) -> SecretToken {
	let attempt = sign_in.authenticate(name, PASSWORD, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::RequiresTwoFactor);
	let user = attempt.needs_second_factor.unwrap();
	two_factor(sign_in).start_challenge(&user).await.unwrap()
}

/// The second step.
async fn complete(
	sign_in: &SignIn,
	challenge: &SecretToken,
	factor: SecondFactor<'_>,
) -> Result<SecretToken, TwoFactorFailure> {
	let attempt = two_factor(sign_in)
		.complete_sign_in(challenge.expose(), factor, false)
		.await
		.unwrap();
	assert_eq!(attempt.session.is_some(), attempt.failure.is_none());
	attempt.session.ok_or_else(|| attempt.failure.unwrap())
}

async fn info(sign_in: &SignIn, token: &SecretToken) -> Option<SessionInfo> {
	let user = sign_in.authenticate_session(token.expose()).await;
	Some(user.unwrap()?.session().unwrap().clone())
}

async fn number(db: &TestDb, sql: &'static str) -> i64 {
	sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

macro_rules! assert_error {
	($result:expr, $error:pat) => {
		let result = $result;
		assert!(matches!(result, Err($error)), "{result:?}");
	};
}

#[tokio::test]
async fn signing_in_takes_the_password_and_a_code() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 3600;
	let sign_in = sign_in_with(&db.pool, options);
	let (alice, device, _) = enroll(&db, &sign_in, "alice").await;
	assert!(alice.two_factor_enabled);
	assert_error!(
		sign_in.create_session(&alice).await,
		IdentityError::NotAllowed
	);
	for _ in 0..3 {
		sign_in.authenticate("alice", "wrong", true).await.unwrap();
	}

	let first = challenge(&sign_in, "alice").await;
	assert_eq!(reload(&sign_in, &alice).await.access_failed_count, 3);
	// A challenge is no session, and the other way round.
	assert_eq!(info(&sign_in, &first).await, None);
	assert!(!sign_in.revoke_session(first.expose()).await.unwrap());
	assert!(
		sign_in
			.list_sessions(&alice.id)
			.await
			.unwrap()
			.iter()
			.all(|session| session.methods().unwrap().len() == 2)
	);
	let wrong = complete(&sign_in, &first, SecondFactor::Code(&device.wrong())).await;
	assert_eq!(wrong.unwrap_err(), TwoFactorFailure::WrongCode);
	let code = device.code();
	let session = complete(&sign_in, &first, SecondFactor::Code(&code)).await;
	let session = session.unwrap();
	let details = info(&sign_in, &session).await.unwrap();
	assert_eq!(
		details.methods(),
		Some(&[AuthMethod::Password, AuthMethod::SecondFactor][..])
	);
	assert!(details.authenticated_within(std::time::Duration::from_secs(60)));
	assert_eq!(
		details.expires_at() - details.authenticated_at().unwrap(),
		8 * 3600
	);
	assert_eq!(
		number(
			&db,
			"SELECT MAX(idle_expires_at - created_at) FROM security_tokens"
		)
		.await,
		3600
	);
	assert_eq!(reload(&sign_in, &alice).await.access_failed_count, 0);

	// Neither the challenge nor the code works again.
	let again = complete(&sign_in, &first, SecondFactor::Code(&code)).await;
	assert_eq!(again.unwrap_err(), TwoFactorFailure::InvalidChallenge);
	let second = challenge(&sign_in, "alice").await;
	let again = complete(&sign_in, &second, SecondFactor::Code(&code)).await;
	assert_eq!(again.unwrap_err(), TwoFactorFailure::WrongCode);
	let as_challenge = complete(&sign_in, &session, SecondFactor::Code(&code)).await;
	assert_eq!(
		as_challenge.unwrap_err(),
		TwoFactorFailure::InvalidChallenge
	);

	forget_step(&db).await;
	let attempt = two_factor(&sign_in)
		.complete_sign_in(second.expose(), SecondFactor::Code(&device.code()), true)
		.await
		.unwrap();
	assert_eq!(attempt.user.as_ref().unwrap().id, alice.id);
	let logged = format!("{attempt:?}");
	assert!(logged.contains("signed_in: true") && !logged.contains("argon2"));
	let details = info(&sign_in, &attempt.session.unwrap()).await.unwrap();
	assert_eq!(
		details.expires_at() - details.authenticated_at().unwrap(),
		14 * 24 * 3600
	);
	assert_eq!(
		number(
			&db,
			"SELECT COUNT(*) FROM security_tokens WHERE idle_expires_at IS NULL"
		)
		.await,
		1
	);
}

#[tokio::test]
async fn a_challenge_ends_with_time_and_with_every_change_of_the_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let (mut alice, device, _) = enroll(&db, &sign_in, "alice").await;
	let refused = async |token: &SecretToken, why: &str| {
		let result = complete(&sign_in, token, SecondFactor::Code(&device.code())).await;
		assert_eq!(
			result.unwrap_err(),
			TwoFactorFailure::InvalidChallenge,
			"{why}"
		);
	};
	let token = challenge(&sign_in, "alice").await;
	let limit = "SELECT expires_at - created_at FROM security_tokens WHERE purpose = 'two-factor'";
	assert_eq!(number(&db, limit).await, 300);
	run(
		&db,
		"UPDATE security_tokens SET expires_at = 1 WHERE purpose = 'two-factor'",
	)
	.await;
	refused(&token, "expired").await;

	let attempt = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	let token = challenge(&sign_in, "alice").await;
	users
		.set_password(&mut alice, OTHER_PASSWORD)
		.await
		.unwrap();
	refused(&token, "new password").await;
	let two_factor = two_factor(&sign_in);
	assert_error!(
		two_factor
			.start_challenge(&attempt.needs_second_factor.unwrap())
			.await,
		IdentityError::SecurityStampMismatch
	);
	users.set_password(&mut alice, PASSWORD).await.unwrap();

	let token = challenge(&sign_in, "alice").await;
	run(&db, "UPDATE user_accounts SET lockout_end = 9999999999").await;
	refused(&token, "locked").await;
	assert_error!(
		two_factor.start_challenge(&alice).await,
		IdentityError::LockedOut
	);
	run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;

	let mut strict = IdentityOptions::default();
	strict.sign_in.require_confirmed_email = true;
	let strict = self::two_factor(&sign_in_with(&db.pool, strict));
	assert_error!(
		strict.start_challenge(&alice).await,
		IdentityError::NotAllowed
	);
	assert_error!(
		strict
			.complete_sign_in(token.expose(), SecondFactor::Code(&device.code()), false)
			.await,
		IdentityError::NotAllowed
	);

	// Nothing above has used up the code.
	complete(&sign_in, &token, SecondFactor::Code(&device.code()))
		.await
		.unwrap();
	let token = challenge(&sign_in, "alice").await;
	users.delete(&alice).await.unwrap();
	refused(&token, "deleted").await;
	assert_eq!(number(&db, "SELECT COUNT(*) FROM user_totp").await, 0);
	assert_eq!(
		number(&db, "SELECT COUNT(*) FROM user_recovery_codes").await,
		0
	);
}

#[tokio::test]
async fn a_second_factor_works_only_for_its_owner() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, alices, _) = enroll(&db, &sign_in, "alice").await;
	let (_, bobs, _) = enroll(&db, &sign_in, "bob").await;
	assert_ne!(alices.secret, bobs.secret);
	let token = challenge(&sign_in, "alice").await;
	for factor in [
		SecondFactor::Code(&bobs.code()),
		SecondFactor::RecoveryCode(bobs.recovery_codes[0].expose()),
		SecondFactor::RecoveryCode(""),
		SecondFactor::Code(""),
	] {
		let result = complete(&sign_in, &token, factor).await;
		assert_eq!(result.unwrap_err(), TwoFactorFailure::WrongCode);
	}
	let bobs_code = SecondFactor::RecoveryCode(bobs.recovery_codes[0].expose());
	let token = challenge(&sign_in, "bob").await;
	complete(&sign_in, &token, bobs_code).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn of_parallel_uses_of_one_code_exactly_one_succeeds() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, _) = enroll(&db, &sign_in, "alice").await;
	for recovery in [false, true] {
		for shared in [false, true] {
			forget_step(&db).await;
			let code = if recovery {
				let index = usize::from(shared);
				device.recovery_codes[index].expose().to_owned()
			} else {
				device.code()
			};
			let one = challenge(&sign_in, "alice").await;
			let mut uses = JoinSet::new();
			for _ in 0..20 {
				let (sign_in, code) = (sign_in.clone(), code.clone());
				let token = if shared {
					one.clone()
				} else {
					challenge(&sign_in, "alice").await
				};
				uses.spawn(async move {
					let factor = if recovery {
						SecondFactor::RecoveryCode(&code)
					} else {
						SecondFactor::Code(&code)
					};
					complete(&sign_in, &token, factor).await.is_ok()
				});
			}
			let accepted = uses.join_all().await.into_iter().filter(|ok| *ok).count();
			assert_eq!(accepted, 1, "recovery: {recovery}, one challenge: {shared}");
			end_pause(&db).await;
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_allows_five_codes_also_in_parallel() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, _) = enroll(&db, &sign_in, "alice").await;
	let token = challenge(&sign_in, "alice").await;
	let mut guesses = JoinSet::new();
	for i in 0..20 {
		let (sign_in, token) = (sign_in.clone(), token.clone());
		let code = format!("{i:032x}");
		guesses.spawn(async move {
			complete(&sign_in, &token, SecondFactor::RecoveryCode(&code))
				.await
				.unwrap_err()
		});
	}
	let failures = guesses.join_all().await;
	let checked = failures
		.iter()
		.filter(|failure| **failure == TwoFactorFailure::WrongCode);
	assert_eq!(checked.count(), 5);
	for factor in [
		SecondFactor::Code(&device.code()),
		SecondFactor::RecoveryCode(device.recovery_codes[0].expose()),
	] {
		let result = complete(&sign_in, &token, factor).await;
		assert_eq!(result.unwrap_err(), TwoFactorFailure::InvalidChallenge);
	}
}

/// Also without lockout, which is about passwords, and wherever a code is accepted.
#[tokio::test]
async fn five_wrong_codes_in_a_row_start_a_pause() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.enabled = false;
	options.lockout.allowed_for_new_users = false;
	let sign_in = sign_in_with(&db.pool, options);
	let (alice, device, session) = enroll(&db, &sign_in, "alice").await;
	let two_factor = two_factor(&sign_in);
	let (wrong, code) = (device.wrong(), device.code());
	let session = session.expose();
	let wrong_code = Some(SecondFactor::Code(&wrong));
	assert_error!(
		two_factor
			.begin_enrollment(session, PASSWORD, wrong_code)
			.await,
		IdentityError::InvalidCode
	);
	assert_error!(
		two_factor
			.disable(session, SecondFactor::Code(&wrong))
			.await,
		IdentityError::InvalidCode
	);
	assert_error!(
		two_factor.regenerate_recovery_codes(session, &wrong).await,
		IdentityError::InvalidCode
	);
	let token = challenge(&sign_in, "alice").await;
	for expected in [TwoFactorFailure::WrongCode, TwoFactorFailure::Paused] {
		let result = complete(&sign_in, &token, SecondFactor::Code(&wrong)).await;
		assert_eq!(result.unwrap_err(), expected);
	}
	let status = two_factor.status(&alice.id).await.unwrap();
	let pause = status.paused_until.unwrap() - now();
	assert!((880..=900).contains(&pause), "{pause}");
	assert!(status.enabled && status.authenticator);

	// The right code is refused everywhere, and does not make the pause longer.
	let result = complete(&sign_in, &token, SecondFactor::Code(&code)).await;
	assert_eq!(result.unwrap_err(), TwoFactorFailure::Paused);
	assert_error!(
		two_factor.disable(session, SecondFactor::Code(&code)).await,
		IdentityError::InvalidCode
	);
	assert_eq!(two_factor.status(&alice.id).await.unwrap(), status);
	// A recovery code works.
	let recovery = SecondFactor::RecoveryCode(device.recovery_codes[0].expose());
	complete(&sign_in, &token, recovery).await.unwrap();

	end_pause(&db).await;
	let token = challenge(&sign_in, "alice").await;
	complete(&sign_in, &token, SecondFactor::Code(&code))
		.await
		.unwrap();
	let store = sign_in.identity_manager().manager().store();
	let stored = store.find_authenticator(&alice.id).await.unwrap().unwrap();
	// The five wrong ones still count for the period.
	assert_eq!((stored.failed_count, stored.window_failures), (0, 5));
}

/// The owner signs in after every fourth wrong code, so no pause ever starts.
#[tokio::test]
async fn a_hundred_wrong_codes_disable_the_authenticator_whatever_the_owner_does() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, _) = enroll(&db, &sign_in, "alice").await;
	let two_factor = two_factor(&sign_in);
	let wrong = device.wrong();
	for round in 0..25 {
		let token = challenge(&sign_in, "alice").await;
		for i in 0..4 {
			let result = complete(&sign_in, &token, SecondFactor::Code(&wrong)).await;
			let expected = if (round, i) == (24, 3) {
				TwoFactorFailure::AuthenticatorDisabled
			} else {
				TwoFactorFailure::WrongCode
			};
			assert_eq!(result.unwrap_err(), expected, "{round} {i}");
		}
		let result = complete(&sign_in, &token, SecondFactor::Code(&device.code())).await;
		assert_eq!(result.is_ok(), round < 24, "{round}");
		forget_step(&db).await;
	}
	let status = two_factor.status(&alice.id).await.unwrap();
	assert!(status.enabled && !status.authenticator);
	// Time does not bring it back.
	run(&db, "UPDATE user_totp SET window_start = 1").await;
	let token = challenge(&sign_in, "alice").await;
	let result = complete(&sign_in, &token, SecondFactor::Code(&device.code())).await;
	assert_eq!(result.unwrap_err(), TwoFactorFailure::AuthenticatorDisabled);

	// A recovery code signs in, and another one changes to a new device.
	let recovery = |i: usize| SecondFactor::RecoveryCode(device.recovery_codes[i].expose());
	let session = complete(&sign_in, &token, recovery(0)).await.unwrap();
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, Some(recovery(1)))
		.await
		.unwrap();
	let new = Device::new(&enrollment);
	two_factor
		.confirm_enrollment(session.expose(), &new.code())
		.await
		.unwrap();
	assert!(two_factor.status(&alice.id).await.unwrap().authenticator);
	forget_step(&db).await;
	let token = challenge(&sign_in, "alice").await;
	complete(&sign_in, &token, SecondFactor::Code(&new.code()))
		.await
		.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_wrong_codes_in_a_row_are_the_end_also_in_parallel() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, _) = enroll(&db, &sign_in, "alice").await;
	run(
		&db,
		"UPDATE user_totp SET failed_count = 96, window_failures = 0",
	)
	.await;
	let store = sign_in.identity_manager().manager().store();
	let alice = sign_in.identity_manager().find_by_name("alice").await;
	let alice = alice.unwrap().unwrap().id;
	let limits = CodeLimits::new(100, 1000, 1000, 1);
	let mut attempts = JoinSet::new();
	for _ in 0..20 {
		let (store, alice) = (store.clone(), alice.clone());
		attempts.spawn(async move { store.count_code_attempt(&alice, 5, limits).await.unwrap() });
	}
	let counted = attempts.join_all().await.into_iter().filter(|ok| *ok);
	assert_eq!(counted.count(), 4);
	let token = challenge(&sign_in, "alice").await;
	let result = complete(&sign_in, &token, SecondFactor::Code(&device.code())).await;
	assert_eq!(result.unwrap_err(), TwoFactorFailure::AuthenticatorDisabled);
}

/// No period as long as the window may have more, wherever it starts.
#[tokio::test]
async fn failures_of_the_window_before_count_too() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, ..) = enroll(&db, &sign_in, "alice").await;
	let store = sign_in.identity_manager().manager().store();
	let limits = CodeLimits::new(10, 100, 1000, 1);
	let state = async || {
		let stored = store.find_authenticator(&alice.id).await.unwrap().unwrap();
		(stored.previous_failures, stored.window_failures)
	};
	let count = async |at: i64| {
		run(&db, "UPDATE user_totp SET failed_count = 0").await;
		let counted = store.count_code_attempt(&alice.id, at, limits).await;
		counted.unwrap()
	};
	for at in [1000, 1050, 1099, 1099, 1099, 1099] {
		assert!(count(at).await);
	}
	assert_eq!(state().await, (0, 6));
	for i in 1..=4 {
		assert!(count(1100 + i).await);
		assert_eq!(state().await, (6, i32::try_from(i).unwrap()));
	}
	assert!(!count(1105).await);
	assert!(!count(9999).await);

	run(&db, "UPDATE user_totp SET window_failures = 3").await;
	assert!(count(1201).await);
	assert_eq!(state().await, (3, 1));
	// After a whole window without any, nothing is left.
	assert!(count(1401).await);
	assert_eq!(state().await, (0, 1));
}

async fn is_live(sign_in: &SignIn, token: &SecretToken) -> bool {
	info(sign_in, token).await.is_some()
}

/// Makes every proof of identity too old.
async fn age(db: &TestDb) {
	let sql = "UPDATE security_tokens SET authenticated_at = authenticated_at - 310";
	run(db, sql).await;
}

#[tokio::test]
async fn turning_two_factor_on_takes_a_fresh_proof_and_ends_other_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let (old, other) = (start(&sign_in, &alice).await, start(&sign_in, &alice).await);

	age(&db).await;
	assert_error!(
		two_factor
			.begin_enrollment(old.expose(), PASSWORD, None)
			.await,
		IdentityError::ProofRequired
	);
	let unknown = sign_in.create_session(&alice).await.unwrap();
	assert_error!(
		two_factor
			.begin_enrollment(unknown.expose(), PASSWORD, None)
			.await,
		IdentityError::ProofRequired
	);
	assert_error!(
		two_factor.begin_enrollment("wrong", PASSWORD, None).await,
		IdentityError::InvalidToken
	);
	let session = sign_in
		.confirm_password(old.expose(), PASSWORD)
		.await
		.unwrap();
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await
		.unwrap();
	let link = enrollment.link.expose();
	assert!(
		link.starts_with("otpauth://totp/Test%20App:alice?secret="),
		"{link}"
	);
	assert!(link.contains(enrollment.secret.expose()));
	assert!(!format!("{enrollment:?}").contains(enrollment.secret.expose()));
	let device = Device::new(&enrollment);
	assert_eq!(device.secret.len(), 20);
	assert!(!reload(&sign_in, &alice).await.two_factor_enabled);
	age(&db).await;
	let code = device.code();
	assert_error!(
		two_factor.confirm_enrollment(session.expose(), &code).await,
		IdentityError::ProofRequired
	);
	let session = sign_in
		.confirm_password(session.expose(), PASSWORD)
		.await
		.unwrap();
	let before = info(&sign_in, &session).await.unwrap();
	let enabled = two_factor
		.confirm_enrollment(session.expose(), &code)
		.await
		.unwrap();
	for ended in [&session, &other, &unknown] {
		assert!(!is_live(&sign_in, ended).await);
	}
	let session = enabled.session;
	let after = info(&sign_in, &session).await.unwrap();
	assert_eq!(
		(after.id(), after.expires_at()),
		(before.id(), before.expires_at())
	);
	assert_eq!(after.methods().unwrap().len(), 2);
	// The first code cannot also sign in.
	let token = challenge(&sign_in, "alice").await;
	let result = complete(&sign_in, &token, SecondFactor::Code(&code)).await;
	assert_eq!(result.unwrap_err(), TwoFactorFailure::WrongCode);
}

#[tokio::test]
async fn changing_the_device_takes_the_old_one_and_ends_other_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (_, device, session) = enroll(&db, &sign_in, "alice").await;
	// Another device: a stolen session that is minutes old is not enough.
	assert_error!(
		two_factor
			.begin_enrollment(session.expose(), PASSWORD, None)
			.await,
		IdentityError::ProofRequired
	);
	let token = challenge(&sign_in, "alice").await;
	let other = complete(&sign_in, &token, SecondFactor::Code(&device.code()))
		.await
		.unwrap();
	forget_step(&db).await;
	let current = Some(SecondFactor::RecoveryCode(
		device.recovery_codes[0].expose(),
	));
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, current)
		.await
		.unwrap();
	let new = Device::new(&enrollment);
	// The old one works until the new one is confirmed.
	let token = challenge(&sign_in, "alice").await;
	complete(&sign_in, &token, SecondFactor::Code(&device.code()))
		.await
		.unwrap();
	forget_step(&db).await;
	let changed = two_factor
		.confirm_enrollment(session.expose(), &new.code())
		.await
		.unwrap();
	assert!(!is_live(&sign_in, &other).await && !is_live(&sign_in, &session).await);
	assert!(is_live(&sign_in, &changed.session).await);
	forget_step(&db).await;
	let token = challenge(&sign_in, "alice").await;
	for old in [
		SecondFactor::Code(&device.code()),
		SecondFactor::RecoveryCode(device.recovery_codes[1].expose()),
	] {
		assert!(complete(&sign_in, &token, old).await.is_err());
	}
	complete(&sign_in, &token, SecondFactor::Code(&new.code()))
		.await
		.unwrap();
}

#[tokio::test]
async fn new_recovery_codes_and_turning_off_take_a_fresh_proof_and_a_code() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (alice, device, session) = enroll(&db, &sign_in, "alice").await;
	let token = challenge(&sign_in, "alice").await;
	let other = complete(&sign_in, &token, SecondFactor::Code(&device.code()))
		.await
		.unwrap();
	forget_step(&db).await;

	// New recovery codes.
	let code = device.code();
	age(&db).await;
	assert_error!(
		two_factor
			.regenerate_recovery_codes(session.expose(), &code)
			.await,
		IdentityError::ProofRequired
	);
	assert_error!(
		two_factor
			.disable(session.expose(), SecondFactor::Code(&code))
			.await,
		IdentityError::ProofRequired
	);
	let session = sign_in
		.confirm_password(session.expose(), PASSWORD)
		.await
		.unwrap();
	assert_error!(
		two_factor
			.regenerate_recovery_codes(session.expose(), device.recovery_codes[1].expose())
			.await,
		IdentityError::InvalidCode
	);
	let codes = two_factor
		.regenerate_recovery_codes(session.expose(), &code)
		.await
		.unwrap();
	assert_eq!(codes.len(), 10);
	forget_step(&db).await;
	let old = SecondFactor::RecoveryCode(device.recovery_codes[0].expose());
	assert_error!(
		two_factor.disable(session.expose(), old).await,
		IdentityError::InvalidCode
	);
	assert!(is_live(&sign_in, &other).await);

	// Off.
	let session = two_factor
		.disable(
			session.expose(),
			SecondFactor::RecoveryCode(codes[0].expose()),
		)
		.await
		.unwrap();
	assert!(is_live(&sign_in, &session).await && !is_live(&sign_in, &other).await);
	assert!(!reload(&sign_in, &alice).await.two_factor_enabled);
	assert_eq!(number(&db, "SELECT COUNT(*) FROM user_totp").await, 0);
	assert_eq!(
		number(&db, "SELECT COUNT(*) FROM user_recovery_codes").await,
		0
	);
	assert_error!(
		two_factor
			.disable(session.expose(), SecondFactor::Code(&code))
			.await,
		IdentityError::TwoFactorNotSetUp
	);
	assert_error!(
		two_factor.confirm_enrollment(session.expose(), &code).await,
		IdentityError::TwoFactorNotSetUp
	);
}

#[tokio::test]
async fn a_reset_by_an_administrator_deletes_everything_and_ends_all_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (mut bob, _, session) = enroll(&db, &sign_in, "bob").await;
	let users = sign_in.identity_manager();
	users
		.disable_two_factor_without_proof(&mut bob)
		.await
		.unwrap();
	assert!(!is_live(&sign_in, &session).await);
	assert_eq!(
		number(&db, "SELECT COUNT(*) FROM user_recovery_codes").await,
		0
	);
	let error = two_factor.start_challenge(&bob).await;
	assert_error!(error, IdentityError::TwoFactorNotSetUp);
	let attempt = sign_in.authenticate("bob", PASSWORD, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
}

#[tokio::test]
async fn guessing_the_first_code_ends_the_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await
		.unwrap();
	let device = Device::new(&enrollment);
	for _ in 0..5 {
		assert_error!(
			two_factor
				.confirm_enrollment(session.expose(), &device.wrong())
				.await,
			IdentityError::InvalidCode
		);
	}
	assert_error!(
		two_factor
			.confirm_enrollment(session.expose(), &device.code())
			.await,
		IdentityError::InvalidToken
	);
	assert_eq!(info(&sign_in, &session).await, None);
	let session = start(&sign_in, &alice).await;
	run(&db, "UPDATE user_totp SET pending_expires_at = 1").await;
	assert_error!(
		two_factor
			.confirm_enrollment(session.expose(), &device.code())
			.await,
		IdentityError::TwoFactorNotSetUp
	);
	assert!(!reload(&sign_in, &alice).await.two_factor_enabled);
	assert_error!(
		two_factor.start_challenge(&alice).await,
		IdentityError::TwoFactorNotSetUp
	);
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_enrollments_only_one_counts() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let first = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await
		.unwrap();
	let second = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await
		.unwrap();
	assert_error!(
		two_factor
			.confirm_enrollment(session.expose(), &Device::new(&first).code())
			.await,
		IdentityError::InvalidCode
	);
	let device = Device::new(&second);
	let mut confirmations = JoinSet::new();
	for i in 0..8 {
		let (sign_in, alice, code) = (sign_in.clone(), alice.clone(), device.code());
		let two_factor = two_factor.clone();
		let session = session.clone();
		confirmations.spawn(async move {
			// Half of them in sessions of their own.
			let session = if i % 2 == 0 {
				session
			} else {
				match sign_in
					.create_session_with(&alice, SessionStart::new([AuthMethod::Password]))
					.await
				{
					Ok(session) => session,
					Err(_) => return None,
				}
			};
			let enabled = two_factor.confirm_enrollment(session.expose(), &code).await;
			enabled.ok()
		});
	}
	let mut enabled: Vec<_> = confirmations
		.join_all()
		.await
		.into_iter()
		.flatten()
		.collect();
	assert_eq!(enabled.len(), 1);
	let enabled = enabled.pop().unwrap();
	assert!(info(&sign_in, &enabled.session).await.is_some());
	assert_eq!(
		number(&db, "SELECT COUNT(*) FROM user_recovery_codes").await,
		10
	);
	let token = challenge(&sign_in, "alice").await;
	let code = SecondFactor::RecoveryCode(enabled.recovery_codes[9].expose());
	let session = complete(&sign_in, &token, code).await.unwrap();
	let details = info(&sign_in, &session).await.unwrap();
	assert!(
		details
			.methods()
			.unwrap()
			.contains(&AuthMethod::RecoveryCode)
	);
	let status = two_factor.status(&alice.id).await.unwrap();
	assert_eq!(status.recovery_codes_left, 9);
}

#[tokio::test]
async fn proving_ones_identity_again_takes_both_factors() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (_, device, session) = enroll(&db, &sign_in, "alice").await;
	let session = sign_in
		.confirm_password(session.expose(), PASSWORD)
		.await
		.unwrap();
	assert_error!(
		sign_in
			.change_email(session.expose(), PASSWORD, "a@example.com")
			.await,
		IdentityError::ProofRequired
	);
	let (code, wrong) = (device.code(), device.wrong());
	let (code, wrong) = (SecondFactor::Code(&code), SecondFactor::Code(&wrong));
	let confirm = async |session: &SecretToken, password: &str, factor| {
		two_factor
			.confirm_identity(session.expose(), password, factor)
			.await
	};
	assert_error!(
		confirm(&session, "wrong", code).await,
		IdentityError::PasswordMismatch
	);
	assert_error!(
		confirm(&session, PASSWORD, wrong).await,
		IdentityError::InvalidCode
	);
	let new = confirm(&session, PASSWORD, code).await.unwrap();
	assert_eq!(info(&sign_in, &session).await, None);
	let session = sign_in
		.change_email(new.expose(), PASSWORD, "a@example.com")
		.await
		.unwrap();
	// The right password does not forgive wrong codes.
	for _ in 0..5 {
		assert_error!(
			confirm(&session, PASSWORD, wrong).await,
			IdentityError::InvalidCode
		);
	}
	assert_eq!(info(&sign_in, &session).await, None);
}

#[tokio::test]
async fn a_secret_that_cannot_be_read_counts_nothing() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, _) = enroll(&db, &sign_in, "alice").await;
	let token = challenge(&sign_in, "alice").await;
	let code = device.code();
	let lost = [
		SecretKeys::new("b", &key(1)).unwrap(),
		SecretKeys::new("a", &key(2)).unwrap(),
	];
	for keys in lost {
		for _ in 0..6 {
			let two_factor = with_keys(&sign_in, keys.clone());
			let error = two_factor
				.complete_sign_in(token.expose(), SecondFactor::Code(&code), false)
				.await;
			assert_error!(error, IdentityError::SecretProtection(_));
		}
	}
	// A value of another user.
	let (_, bobs, _) = enroll(&db, &sign_in, "bob").await;
	let secrets: Vec<String> = sqlx::query_scalar("SELECT secret FROM user_totp ORDER BY user_id")
		.fetch_all(&db.pool)
		.await
		.unwrap();
	run(
		&db,
		format!("UPDATE user_totp SET secret = '{}'", secrets[1]),
	)
	.await;
	let error = two_factor(&sign_in)
		.complete_sign_in(token.expose(), SecondFactor::Code(&bobs.code()), false)
		.await;
	assert_error!(error, IdentityError::SecretProtection(_));
	run(
		&db,
		format!(
			"UPDATE user_totp SET secret = '{}' WHERE user_id = '{}'",
			secrets[0], alice.id
		),
	)
	.await;

	// A new key takes over at the next code.
	let both = SecretKeys::new("b", &key(2)).unwrap();
	let both = with_keys(&sign_in, both.with_old_key("a", &key(1)).unwrap());
	let attempt = both
		.complete_sign_in(token.expose(), SecondFactor::Code(&code), false)
		.await
		.unwrap();
	assert_eq!(attempt.failure, None);
	forget_step(&db).await;
	let only_new = with_keys(&sign_in, SecretKeys::new("b", &key(2)).unwrap());
	let token = challenge(&sign_in, "alice").await;
	let attempt = only_new
		.complete_sign_in(token.expose(), SecondFactor::Code(&device.code()), false)
		.await
		.unwrap();
	assert_eq!(attempt.failure, None);
}

#[tokio::test]
async fn no_secret_or_code_is_stored_in_plain_text() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (_, device, session) = enroll(&db, &sign_in, "alice").await;
	let token = challenge(&sign_in, "alice").await;
	let code = device.code();
	let current = Some(SecondFactor::Code(&code));
	let pending = two_factor
		.begin_enrollment(session.expose(), PASSWORD, current)
		.await
		.unwrap();
	let mut stored = Vec::new();
	for (table, columns) in [
		("user_totp", &["secret", "pending_secret"][..]),
		("user_recovery_codes", &["code_hash"]),
		(
			"security_tokens",
			&["token_hash", "session_id", "auth_methods"],
		),
	] {
		for column in columns {
			let sql = format!("SELECT {column} FROM {table}");
			let values: Vec<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
				.fetch_all(&db.pool)
				.await
				.unwrap();
			assert!(values.iter().any(Option::is_some), "{column}");
			stored.extend(values.into_iter().flatten());
		}
	}
	let stored = stored.join(" ").to_lowercase();
	let hex = |bytes: &[u8]| {
		let digits: Vec<_> = bytes.iter().map(|b| format!("{b:02x}")).collect();
		digits.concat()
	};
	let mut secrets = vec![
		hex(&device.secret),
		hex(&Device::new(&pending).secret),
		pending.secret.expose().to_lowercase(),
		token.expose().to_owned(),
		session.expose().to_owned(),
	];
	for code in &device.recovery_codes {
		secrets.push(code.expose().to_owned());
		secrets.push(code.expose().replace('-', ""));
	}
	for secret in secrets {
		assert!(!stored.contains(&secret));
	}
}

/// As an older version left it, when the host checked a second factor of its own.
#[tokio::test]
async fn two_factor_without_an_authenticator_never_leads_to_a_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let mut alice = register(&sign_in, "alice").await;
	set_two_factor(&db.pool, &mut alice, true).await;
	assert_error!(
		two_factor.start_challenge(&alice).await,
		IdentityError::TwoFactorNotSetUp
	);
	assert_error!(
		sign_in.create_session(&alice).await,
		IdentityError::NotAllowed
	);
	let status = two_factor.status(&alice.id).await.unwrap();
	assert!(status.enabled && !status.authenticator);
	// Nor does an authenticator that was left behind.
	let (mut bob, ..) = enroll(&db, &sign_in, "bob").await;
	set_two_factor(&db.pool, &mut bob, false).await;
	assert_error!(
		two_factor.start_challenge(&bob).await,
		IdentityError::TwoFactorNotSetUp
	);
	let users = sign_in.identity_manager();
	users
		.disable_two_factor_without_proof(&mut alice)
		.await
		.unwrap();
	sign_in.create_session(&alice).await.unwrap();
	assert_error!(
		two_factor.status(&"nobody".to_owned()).await,
		IdentityError::UserNotFound
	);
}

/// Another request begins again after this one has read the secret and checked the code.
#[tokio::test]
async fn a_secret_replaced_during_its_confirmation_is_not_activated() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let store = sign_in.identity_manager().manager().store();
	let begin = async || {
		two_factor
			.begin_enrollment(session.expose(), PASSWORD, None)
			.await
			.unwrap();
		let stored = store.find_authenticator(&alice.id).await.unwrap().unwrap();
		stored.pending_secret.unwrap()
	};
	let (checked, latest) = (begin().await, begin().await);
	let old_token_hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	for (secret, accepted) in [(&checked, false), (&latest, true)] {
		let codes = ["hash".to_owned()];
		let session = SessionChange::new(&old_token_hash, "new", "pwd mfa");
		let mut confirmation = AuthenticatorConfirmation::new(&alice.id, now(), session);
		confirmation.old_security_stamp = alice.security_stamp.as_deref().unwrap();
		confirmation.pending_secret = secret;
		confirmation.step = 1;
		confirmation.recovery_code_hashes = &codes;
		confirmation.security_stamp = "new";
		confirmation.concurrency_stamp = "new";
		let confirmed = store.confirm_authenticator(confirmation).await.unwrap();
		assert_eq!(confirmed, accepted);
		assert_eq!(reload(&sign_in, &alice).await.two_factor_enabled, accepted);
	}
}

/// What `new` leaves empty must match nothing, so that a forgotten field changes nothing.
#[tokio::test]
async fn the_store_refuses_a_change_with_nothing_but_the_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, _, session) = enroll(&db, &sign_in, "alice").await;
	let store = sign_in.identity_manager().manager().store();
	let waiting = challenge(&sign_in, "alice").await;
	let before = store.find_authenticator(&alice.id).await.unwrap();
	let (id, now, later) = (&alice.id, now(), now() + 1000);
	let codes = ["hash".to_owned()];
	let of_session = SessionChange::new("", "new", "pwd mfa");
	let results = [
		store.issue_session(NewSession::new(id, now, later)).await,
		store.issue_challenge(NewSession::new(id, now, later)).await,
		store
			.complete_challenge(ChallengeCompletion::new(id, now, later))
			.await,
		store.renew_session(SessionRenewal::new(id, now)).await,
		store
			.change_password_in_session(SessionPasswordChange::new(id, now))
			.await,
		store
			.change_email_in_session(SessionEmailChange::new(id, now))
			.await,
		store
			.confirm_contact(ContactConfirmation::new(Contact::Email, id, now))
			.await,
		store
			.extend_session("", IdleExtension::new(now, later))
			.await,
		store
			.set_pending_secret(PendingSecret::new(id, now, later))
			.await,
		store
			.confirm_authenticator(AuthenticatorConfirmation::new(id, now, of_session))
			.await,
		store
			.accept_code(AcceptedCode::new(id, now, i64::MAX))
			.await,
		store
			.replace_recovery_codes(NewRecoveryCodes::new(id, now, &codes))
			.await,
		store
			.remove_two_factor(TwoFactorRemoval::new(id, now))
			.await,
	];
	for (change, result) in results.into_iter().enumerate() {
		assert!(!result.unwrap(), "change {change}");
	}
	assert_eq!(reload(&sign_in, &alice).await, alice);
	assert_eq!(store.find_authenticator(id).await.unwrap(), before);
	assert_eq!(store.count_recovery_codes(id).await.unwrap(), 10);
	let user = sign_in.find_session_user(session.expose()).await.unwrap();
	assert_eq!(user.map(|user| user.id), Some(alice.id.clone()));
	let tokens = "SELECT COUNT(*) FROM security_tokens";
	let tokens: i64 = sqlx::query_scalar(tokens)
		.fetch_one(&db.pool)
		.await
		.unwrap();
	assert_eq!(tokens, 2, "the session and the challenge {waiting:?}");
}

/// On `MySQL`, a statement that finds no row locks the gap, for other users too.
#[tokio::test(flavor = "multi_thread")]
async fn different_users_do_not_block_each_other() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..8 {
		let mut users = JoinSet::new();
		for i in 0..4 {
			let sign_in = sign_in.clone();
			let user = register(&sign_in, &format!("user{round}-{i}")).await;
			let pool = db.pool.clone();
			users.spawn(async move {
				let two_factor = two_factor(&sign_in);
				let session = start(&sign_in, &user).await;
				let enrollment = two_factor
					.begin_enrollment(session.expose(), PASSWORD, None)
					.await;
				let device = Device::new(&enrollment.unwrap());
				let session = two_factor
					.confirm_enrollment(session.expose(), &device.code())
					.await
					.unwrap()
					.session;
				for _ in 0..3 {
					sqlx::query(sqlx::AssertSqlSafe(format!(
						"UPDATE user_totp SET last_used_step = NULL WHERE user_id = '{}'",
						user.id
					)))
					.execute(&pool)
					.await
					.unwrap();
					two_factor
						.regenerate_recovery_codes(session.expose(), &device.code())
						.await
						.unwrap();
				}
			});
		}
		users.join_all().await;
	}
}

#[tokio::test]
async fn a_missing_key_does_not_end_the_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, session) = enroll(&db, &sign_in, "alice").await;
	let without_key = with_keys(&sign_in, SecretKeys::new("b", &key(2)).unwrap());
	let code = device.code();
	let code = SecondFactor::Code(&code);
	for _ in 0..7 {
		assert_error!(
			without_key
				.confirm_identity(session.expose(), PASSWORD, code)
				.await,
			IdentityError::SecretProtection(_)
		);
	}
	two_factor(&sign_in)
		.confirm_identity(session.expose(), PASSWORD, code)
		.await
		.unwrap();
}

/// Changes the user while the code is being checked.
#[derive(Clone)]
struct ChangesUser {
	keys: SecretKeys,
	pool: sqlx::Pool<crate::backend::Db>,
	sql: &'static str,
}

impl SecretProtector for ChangesUser {
	type Error = SecretKeyError;

	async fn protect(&self, context: &[u8], plain: &[u8]) -> Result<String, SecretKeyError> {
		self.keys.protect(context, plain).await
	}

	async fn unprotect(&self, context: &[u8], stored: &str) -> Result<Vec<u8>, SecretKeyError> {
		sqlx::raw_sql(self.sql).execute(&self.pool).await.unwrap();
		self.keys.unprotect(context, stored).await
	}

	fn is_outdated(&self, stored: &str) -> bool {
		self.keys.is_outdated(stored)
	}
}

#[tokio::test]
async fn a_change_while_the_code_is_checked_ends_the_sign_in() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, _) = enroll(&db, &sign_in, "alice").await;
	for sql in [
		"UPDATE user_accounts SET security_stamp = 'new'",
		"UPDATE user_accounts SET lockout_end = 9999999999",
		"DELETE FROM user_accounts",
	] {
		let token = challenge(&sign_in, "alice").await;
		let protector = ChangesUser {
			keys: SecretKeys::new("a", &key(1)).unwrap(),
			pool: db.pool.clone(),
			sql,
		};
		let attempt = TwoFactorManager::new(sign_in.clone(), protector, "Test App")
			.complete_sign_in(token.expose(), SecondFactor::Code(&device.code()), false)
			.await
			.unwrap();
		assert!(attempt.session.is_none(), "{sql}");
		assert_eq!(attempt.failure, Some(TwoFactorFailure::InvalidChallenge));
		run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;
		forget_step(&db).await;
	}
}

/// Strangers can cause one, so it must not keep the owner out, nor may a sign-in lift it.
#[tokio::test]
async fn an_automatic_lockout_does_not_stop_a_challenge_and_stays() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, _) = enroll(&db, &sign_in, "alice").await;
	let token = challenge(&sign_in, "alice").await;
	run(
		&db,
		"UPDATE user_accounts SET auto_lockout_end = 9999999999, access_failed_count = 2",
	)
	.await;
	complete(&sign_in, &token, SecondFactor::Code(&device.code()))
		.await
		.unwrap();
	let alice = reload(&sign_in, &alice).await;
	assert_eq!(
		(alice.auto_lockout_end, alice.access_failed_count),
		(Some(9_999_999_999), 2)
	);
}

/// Whatever the moment, the answer is a refusal like any other, and never an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_simultaneous_change_is_a_plain_refusal() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..40_u64 {
		let name = format!("user{round}");
		let mut user = register(&sign_in, &name).await;
		set_two_factor(&db.pool, &mut user, true).await;
		run(
			&db,
			format!(
				"INSERT INTO user_totp (user_id, secret) VALUES ('{}', 'unreadable')",
				user.id
			),
		)
		.await;
		let token = challenge(&sign_in, &name).await;
		let second = tokio::spawn({
			let (sign_in, token) = (sign_in.clone(), token.clone());
			async move {
				two_factor(&sign_in)
					.complete_sign_in(token.expose(), SecondFactor::RecoveryCode("x"), false)
					.await
			}
		});
		tokio::time::sleep(std::time::Duration::from_micros(round * 50)).await;
		let users = sign_in.identity_manager();
		match round % 3 {
			0 => users.update_security_stamp(&mut user).await.unwrap(),
			1 => assert!(users.delete(&user).await.unwrap()),
			_ => users
				.set_lockout_end(&mut user, Some(i64::MAX))
				.await
				.unwrap(),
		}
		let attempt = second.await.unwrap().unwrap();
		assert!(attempt.session.is_none() && attempt.failure.is_some());
	}
}

/// Codes alone must not keep a stolen session fresh.
#[tokio::test]
async fn turning_two_factor_on_or_off_is_no_fresh_proof() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let sql = "UPDATE security_tokens SET authenticated_at = authenticated_at - 200";
	run(&db, sql).await;
	let proved = async |token: &SecretToken| {
		let info = info(&sign_in, token).await.unwrap();
		info.authenticated_at().unwrap()
	};
	let before = proved(&session).await;
	let enrollment = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	let device = Device::new(&enrollment.unwrap());
	let enabled = two_factor
		.confirm_enrollment(session.expose(), &device.code())
		.await
		.unwrap();
	assert_eq!(proved(&enabled.session).await, before);
	forget_step(&db).await;
	let code = device.code();
	let session = two_factor
		.disable(enabled.session.expose(), SecondFactor::Code(&code))
		.await
		.unwrap();
	assert_eq!(proved(&session).await, before);
	run(&db, sql).await;
	let again = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	assert!(matches!(again, Err(IdentityError::ProofRequired)));
}

#[tokio::test]
async fn signing_out_everywhere_ends_a_pending_second_step() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, _) = enroll(&db, &sign_in, "alice").await;
	let (_, bobs, _) = enroll(&db, &sign_in, "bob").await;
	let pending = challenge(&sign_in, "alice").await;
	let other = challenge(&sign_in, "bob").await;
	assert_eq!(sign_in.revoke_sessions(&alice.id).await.unwrap(), 1);
	let code = device.code();
	let result = complete(&sign_in, &pending, SecondFactor::Code(&code)).await;
	assert_eq!(result.unwrap_err(), TwoFactorFailure::InvalidChallenge);
	let code = bobs.code();
	assert!(
		complete(&sign_in, &other, SecondFactor::Code(&code))
			.await
			.is_ok()
	);
}

/// RT-201: a stolen session and the password are not enough to shut the owner out.
#[tokio::test]
async fn a_new_password_in_a_session_takes_the_second_factor_too() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let (alice, device, stolen) = enroll(&db, &sign_in, "alice").await;
	run(&db, "UPDATE security_tokens SET authenticated_at = 0").await;
	let pending = challenge(&sign_in, "alice").await;
	let owner = complete(&sign_in, &pending, SecondFactor::Code(&device.code())).await;
	let owner = owner.unwrap();

	let change = async |session: &SecretToken, current: &str| {
		sign_in
			.change_password(session.expose(), current, OTHER_PASSWORD)
			.await
	};
	// Refused before the password is looked at, so the answer says nothing about it.
	for password in [PASSWORD, "wrong", PASSWORD, "wrong", "wrong", "wrong"] {
		assert_error!(
			change(&stolen, password).await,
			IdentityError::ProofRequired
		);
	}
	let fresh = sign_in.confirm_password(stolen.expose(), PASSWORD).await;
	let fresh = fresh.unwrap();
	assert_error!(change(&fresh, PASSWORD).await, IdentityError::ProofRequired);
	assert!(is_live(&sign_in, &owner).await);
	assert_eq!(
		reload(&sign_in, &alice).await.password_hash,
		alice.password_hash
	);

	// A sign-in with both factors a moment ago is enough, but the current password still counts.
	for _ in 0..4 {
		assert_error!(
			change(&owner, "wrong").await,
			IdentityError::PasswordMismatch
		);
	}
	let owner = change(&owner, PASSWORD).await.unwrap();
	assert!(is_live(&sign_in, &owner).await && !is_live(&sign_in, &fresh).await);

	// Later, `confirm_identity` gives the proof. A lost authenticator is no obstacle.
	run(&db, "UPDATE security_tokens SET authenticated_at = 0").await;
	let back = async |session: &SecretToken| {
		sign_in
			.change_password(session.expose(), OTHER_PASSWORD, PASSWORD)
			.await
	};
	assert_error!(back(&owner).await, IdentityError::ProofRequired);
	let recovery = SecondFactor::RecoveryCode(device.recovery_codes[0].expose());
	let owner = two_factor
		.confirm_identity(owner.expose(), OTHER_PASSWORD, recovery)
		.await
		.unwrap();
	let owner = back(&owner).await.unwrap();
	assert!(is_live(&sign_in, &owner).await);
}

/// RT-203: the policy for a route decides like the manager. `authenticated_within` does not.
#[tokio::test]
async fn a_policy_asks_for_the_second_factor_as_the_manager_does() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, both) = enroll(&db, &sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let bobs = start(&sign_in, &bob).await;
	let limit = std::time::Duration::from_secs(300);
	let recent = Policy::<String>::recently_authenticated(limit);
	let agree = async |token: &SecretToken, expected: bool| {
		let user = sign_in.authenticate_session(token.expose()).await.unwrap();
		assert_eq!(recent.allows(&user.unwrap()), expected);
		let user = sign_in.find_recently_authenticated_user(token.expose());
		assert_eq!(user.await.is_ok(), expected);
	};
	agree(&both, true).await;
	agree(&bobs, true).await;
	let password = sign_in.confirm_password(both.expose(), PASSWORD).await;
	let password = password.unwrap();
	agree(&password, false).await;
	let user = sign_in.authenticate_session(password.expose()).await;
	let user = user.unwrap().unwrap();
	assert!(user.two_factor_enabled());
	assert!(Policy::authenticated_within(limit).allows(&user));
	let code = device.code();
	let both = two_factor(&sign_in)
		.confirm_identity(password.expose(), PASSWORD, SecondFactor::Code(&code))
		.await
		.unwrap();
	agree(&both, true).await;
	age(&db).await;
	agree(&both, false).await;
	agree(&bobs, false).await;
}

/// RT-204: whatever ends the session in which an enrollment was begun ends the enrollment.
#[tokio::test]
async fn an_enrollment_ends_with_the_session_that_began_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	for how in ["everywhere", "by-id", "sign-out", "password", "nothing"] {
		let (mut alice, device, stolen) = enroll(&db, &sign_in, how).await;
		let code = device.code();
		let current = Some(SecondFactor::Code(&code));
		let begun = two_factor
			.begin_enrollment(stolen.expose(), PASSWORD, current)
			.await;
		let planted = Device::new(&begun.unwrap());
		let users = sign_in.identity_manager();
		match how {
			"everywhere" => drop(sign_in.revoke_sessions(&alice.id).await.unwrap()),
			"by-id" => {
				let id = info(&sign_in, &stolen).await.unwrap();
				let ended = sign_in.revoke_session_by_id(&alice.id, id.id().unwrap());
				assert!(ended.await.unwrap());
			}
			"sign-out" => assert!(sign_in.revoke_session(stolen.expose()).await.unwrap()),
			"password" => users.set_password(&mut alice, PASSWORD).await.unwrap(),
			_ => {}
		}
		let pending = challenge(&sign_in, how).await;
		let recovery = SecondFactor::RecoveryCode(device.recovery_codes[0].expose());
		let session = complete(&sign_in, &pending, recovery).await.unwrap();
		let confirmed = two_factor
			.confirm_enrollment(session.expose(), &planted.code())
			.await;
		assert_error!(confirmed, IdentityError::TwoFactorNotSetUp);
		// The old device still works, and the refusal counted nothing.
		assert!(is_live(&sign_in, &session).await);
		forget_step(&db).await;
		let pending = challenge(&sign_in, how).await;
		complete(&sign_in, &pending, SecondFactor::Code(&device.code()))
			.await
			.unwrap();
	}
}

/// The session keeps its ID through a new password, but whoever had the old token has lost it.
#[tokio::test]
async fn an_enrollment_ends_with_a_new_password_in_the_same_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let begun = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	let planted = Device::new(&begun.unwrap());
	let session = sign_in
		.change_password(session.expose(), PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_error!(
		two_factor
			.confirm_enrollment(session.expose(), &planted.code())
			.await,
		IdentityError::TwoFactorNotSetUp
	);
	// A new token for the same session changes nothing: the user may have to prove who they are.
	let begun = two_factor
		.begin_enrollment(session.expose(), OTHER_PASSWORD, None)
		.await;
	let device = Device::new(&begun.unwrap());
	let session = sign_in
		.confirm_password(session.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	let enabled = two_factor
		.confirm_enrollment(session.expose(), &device.code())
		.await
		.unwrap();
	forget_step(&db).await;
	let proof = two_factor
		.confirm_identity(
			enabled.session.expose(),
			OTHER_PASSWORD,
			SecondFactor::Code(&device.code()),
		)
		.await;
	assert!(proof.is_ok(), "{proof:?}");
}

/// RT-205: a host with sessions of its own that looks only at `user` must not skip the second step.
#[tokio::test]
async fn only_a_finished_sign_in_hands_out_the_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, device, _) = enroll(&db, &sign_in, "alice").await;
	let attempt = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::RequiresTwoFactor);
	assert!(attempt.user.is_none());
	let user = attempt.needs_second_factor.unwrap();
	assert!(
		format!("{:?}", sign_in.authenticate("alice", PASSWORD, true).await).contains(&user.id)
	);

	// The same in the second step: a wrong code gives somebody to write to, but nobody to sign in.
	let two_factor = two_factor(&sign_in);
	let pending = two_factor.start_challenge(&user).await.unwrap();
	let wrong = device.wrong();
	let refused = two_factor
		.complete_sign_in(pending.expose(), SecondFactor::Code(&wrong), false)
		.await
		.unwrap();
	assert!(refused.session.is_none() && refused.user.is_none());
	assert_eq!(refused.refused_user.as_ref().unwrap().id, user.id);
	assert!(format!("{refused:?}").contains(&user.id));
	let accepted = two_factor
		.complete_sign_in(pending.expose(), SecondFactor::Code(&device.code()), false)
		.await
		.unwrap();
	assert!(accepted.session.is_some() && accepted.refused_user.is_none());
	assert_eq!(accepted.user.unwrap().id, user.id);
}

/// RT-207: someone with the password can go on trying codes in one session. What stops them are the
/// limits of the authenticator.
#[tokio::test]
async fn a_right_password_starts_the_count_of_the_session_again_but_not_that_of_the_authenticator()
{
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, mut session) = enroll(&db, &sign_in, "alice").await;
	let two_factor = two_factor(&sign_in);
	let wrong = device.wrong();
	for tried in 1..=8 {
		let factor = SecondFactor::Code(&wrong);
		let result = two_factor
			.confirm_identity(session.expose(), PASSWORD, factor)
			.await;
		assert_error!(result, IdentityError::InvalidCode);
		if tried == 4 {
			let renewed = sign_in.confirm_password(session.expose(), PASSWORD).await;
			session = renewed.unwrap();
		}
		let status = two_factor.status(&alice.id).await.unwrap();
		assert_eq!(status.paused_until.is_some(), tried >= 5, "{tried}");
	}
	// Eight wrong ones, and the session is alive, but the right code is refused too.
	assert!(is_live(&sign_in, &session).await);
	let code = device.code();
	let result = two_factor
		.confirm_identity(session.expose(), PASSWORD, SecondFactor::Code(&code))
		.await;
	assert_error!(result, IdentityError::InvalidCode);
}

/// RT-601: someone who knows only the password pauses or disables the authenticator with wrong codes.
/// The owner must not lose the session over right codes that nobody looked at.
#[tokio::test]
async fn a_code_that_was_not_checked_does_not_count_in_the_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, device, mut session) = enroll(&db, &sign_in, "alice").await;
	let two_factor = two_factor(&sign_in);
	let confirm = async |session: &SecretToken, password: &str, factor| {
		two_factor
			.confirm_identity(session.expose(), password, factor)
			.await
	};
	let change = async |session: &SecretToken| {
		sign_in
			.change_password(session.expose(), PASSWORD, OTHER_PASSWORD)
			.await
	};
	let (code, wrong) = (device.code(), device.wrong());
	let (code, wrong) = (SecondFactor::Code(&code), SecondFactor::Code(&wrong));
	for state in ["paused", "disabled"] {
		if state == "paused" {
			let stranger = challenge(&sign_in, "alice").await;
			for _ in 0..5 {
				complete(&sign_in, &stranger, wrong).await.unwrap_err();
			}
		} else {
			run(
				&db,
				"UPDATE user_totp SET failed_count = 100, retry_after = NULL",
			)
			.await;
		}
		age(&db).await;
		// Right or wrong, the code gets the same answer, so there is nothing to learn from it either.
		for i in 0..12 {
			let factor = if i % 3 == 0 { wrong } else { code };
			assert_error!(
				confirm(&session, PASSWORD, factor).await,
				IdentityError::InvalidCode
			);
		}
		assert!(is_live(&sign_in, &session).await, "{state}");
		let counted =
			"SELECT COUNT(*) FROM security_tokens WHERE attempts > 0 AND purpose = 'session'";
		assert_eq!(number(&db, counted).await, 0, "{state}");
		assert_error!(change(&session).await, IdentityError::ProofRequired);
		// What the documentation tells to offer.
		let status = two_factor.status(&alice.id).await.unwrap();
		assert_eq!(status.paused_until.is_some(), state == "paused");
		assert_eq!(status.authenticator, state == "paused");
		let recovery = &device.recovery_codes[usize::from(state == "paused")];
		let recovery = SecondFactor::RecoveryCode(recovery.expose());
		session = confirm(&session, PASSWORD, recovery).await.unwrap();
	}
	// Wrong passwords and wrong recovery codes still count, also now.
	let pending = challenge(&sign_in, "alice").await;
	let recovery = SecondFactor::RecoveryCode(device.recovery_codes[2].expose());
	let other = complete(&sign_in, &pending, recovery).await.unwrap();
	for (session, password, factor) in [
		(&session, "wrong", code),
		(&other, PASSWORD, SecondFactor::RecoveryCode("wrong")),
	] {
		for i in 0..5 {
			assert!(is_live(&sign_in, session).await, "{i}");
			// In between, one that does not count must not take back one that does.
			assert_error!(
				confirm(session, PASSWORD, code).await,
				IdentityError::InvalidCode
			);
			assert!(confirm(session, password, factor).await.is_err());
		}
		assert!(!is_live(&sign_in, session).await);
	}
}

/// RT-604: sessions of a version without IDs cannot be told apart, so none of them can enroll.
#[tokio::test]
async fn a_session_without_an_id_cannot_set_up_an_authenticator() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let begun = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	let device = Device::new(&begun.unwrap());
	let (_, bobs, bobs_session) = enroll(&db, &sign_in, "bob").await;
	run(&db, "UPDATE security_tokens SET session_id = NULL").await;
	assert_error!(
		two_factor
			.begin_enrollment(session.expose(), PASSWORD, None)
			.await,
		IdentityError::InvalidToken
	);
	assert_error!(
		two_factor
			.confirm_enrollment(session.expose(), &device.code())
			.await,
		IdentityError::InvalidToken
	);
	// Refused before the recovery code is used up.
	let current = SecondFactor::RecoveryCode(bobs.recovery_codes[0].expose());
	let result = two_factor
		.begin_enrollment(bobs_session.expose(), PASSWORD, Some(current))
		.await;
	assert_error!(result, IdentityError::InvalidToken);
	let used = "SELECT COUNT(*) FROM user_recovery_codes WHERE used_at IS NOT NULL";
	assert_eq!(number(&db, used).await, 0);
	// A new sign-in is all it takes.
	let session = start(&sign_in, &alice).await;
	let begun = two_factor
		.begin_enrollment(session.expose(), PASSWORD, None)
		.await;
	let device = Device::new(&begun.unwrap());
	let enabled = two_factor
		.confirm_enrollment(session.expose(), &device.code())
		.await;
	assert!(enabled.is_ok(), "{enabled:?}");
}

/// RT-603, RT-704: a secret that a host has stored itself, or an older version.
#[tokio::test]
async fn a_stored_secret_of_any_length_works() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, _, mut session) = enroll(&db, &sign_in, "alice").await;
	let two_factor = two_factor(&sign_in);
	let keys = SecretKeys::new("a", &key(1)).unwrap();
	let context = format!("axum-identity totp {}", alice.id);
	for len in [10, 16, 20, 32, 64] {
		let secret: Vec<u8> = (1..=len).collect();
		let stored = keys.protect(context.as_bytes(), &secret).await.unwrap();
		run(&db, format!("UPDATE user_totp SET secret = '{stored}'")).await;
		forget_step(&db).await;
		let code = code_at(&secret, step_at(now()));
		session = two_factor
			.confirm_identity(session.expose(), PASSWORD, SecondFactor::Code(&code))
			.await
			.unwrap_or_else(|error| panic!("{len} bytes: {error}"));
	}
}

/// RT-203, RT-209: at every age and with every method, not only for the usual sessions.
#[tokio::test]
async fn policy_and_manager_agree_about_every_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let bob = register(&sign_in, "bob").await;
	let session = start(&sign_in, &bob).await;
	let policy = Policy::<String>::recently_authenticated(std::time::Duration::from_secs(300));
	let mut allowed = Vec::new();
	for on in ["FALSE", "TRUE"] {
		run(
			&db,
			format!("UPDATE user_accounts SET two_factor_enabled = {on}"),
		)
		.await;
		for (when, at) in [
			("unknown", "NULL".to_owned()),
			("ever", "0".into()),
			("never", i64::MAX.to_string()),
			("ahead", (now() + 40).to_string()),
			("too far ahead", (now() + 90).to_string()),
			("recent", (now() - 200).to_string()),
			("old", (now() - 330).to_string()),
		] {
			for methods in ["NULL", "''", "'pwd'", "'pwd mfa'", "'mfax pwd'"] {
				let sql = format!(
					"UPDATE security_tokens SET authenticated_at = {at}, auth_methods = {methods}"
				);
				run(&db, sql).await;
				let user = sign_in.authenticate_session(session.expose()).await;
				let by_policy = policy.allows(&user.unwrap().unwrap());
				let user = sign_in.find_recently_authenticated_user(session.expose());
				let by_manager = user.await.is_ok();
				assert_eq!(by_policy, by_manager, "{on} {when} {methods}");
				if by_manager {
					allowed.push((on, when, methods));
				}
			}
		}
	}
	allowed.retain(|(on, ..)| *on == "TRUE");
	let expected = [
		("TRUE", "ahead", "'pwd mfa'"),
		("TRUE", "recent", "'pwd mfa'"),
	];
	assert_eq!(allowed, expected);
}

/// RT-201: `change_password` has read the user when two-factor is turned on in another session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_password_and_turning_two_factor_on_do_not_mix() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = two_factor(&sign_in);
	for round in 0..20_u64 {
		let user = register(&sign_in, &format!("user{round}")).await;
		let (session, other) = (start(&sign_in, &user).await, start(&sign_in, &user).await);
		let begun = two_factor
			.begin_enrollment(session.expose(), PASSWORD, None)
			.await;
		let code = Device::new(&begun.unwrap()).code();
		let changing = tokio::spawn({
			let sign_in = sign_in.clone();
			async move {
				sign_in
					.change_password(other.expose(), PASSWORD, OTHER_PASSWORD)
					.await
			}
		});
		tokio::time::sleep(std::time::Duration::from_micros(round * 150)).await;
		let enabled = two_factor.confirm_enrollment(session.expose(), &code).await;
		let changed = changing.await.unwrap();
		assert_ne!(enabled.is_ok(), changed.is_ok(), "{enabled:?} {changed:?}");
		let user = reload(&sign_in, &user).await;
		assert_eq!(user.two_factor_enabled, enabled.is_ok());
	}
}
