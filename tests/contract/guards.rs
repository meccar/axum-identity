//! Input and settings that used to switch a protection off without a word, or to cost far more than
//! they should.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::security::PasswordValidator;
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::{
	IdentityError, IdentityOptions, PasswordOptions, SignInFailure, SignInManager, SignInResult,
	TIdentityManager, UserAccount, UserAccountManager,
};

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, TestDb, Users, db, fast_hasher, migrated, sign_in,
	sign_in_with,
};

const COMMON: &str = "correct horse battery staple";

/// Refuses passwords with a certain word, and counts how often it is asked.
#[derive(Clone)]
struct Without(&'static str, Arc<AtomicUsize>);

impl Without {
	fn new(word: &'static str) -> Self {
		Self(word, Arc::default())
	}
}

impl PasswordValidator for Without {
	fn validate(&self, password: &str, _: &PasswordOptions) -> Vec<String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		if password.contains(self.0) {
			vec![format!("password must not contain {}", self.0)]
		} else {
			Vec::new()
		}
	}
}

fn reasons<T: std::fmt::Debug>(result: Result<T, IdentityError<sqlx::Error>>) -> Vec<String> {
	match result {
		Err(IdentityError::PasswordValidation(reasons)) => reasons,
		other => panic!("{other:?}"),
	}
}

/// Remembers the longest password it was given, and counts new hashes and checks.
#[derive(Clone)]
struct Recording {
	inner: FastHasher,
	longest: Arc<AtomicUsize>,
	hashes: Arc<AtomicUsize>,
	checks: Arc<AtomicUsize>,
}

impl Recording {
	fn new() -> Self {
		Self {
			inner: fast_hasher(),
			longest: Arc::default(),
			hashes: Arc::default(),
			checks: Arc::default(),
		}
	}

	/// New hashes, checks and the longest password since the last call.
	fn take(&self) -> (usize, usize, usize) {
		let take = |counter: &AtomicUsize| counter.swap(0, Ordering::SeqCst);
		(take(&self.hashes), take(&self.checks), take(&self.longest))
	}
}

impl PasswordHasher for Recording {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.hashes.fetch_add(1, Ordering::SeqCst);
		self.longest.fetch_max(password.len(), Ordering::SeqCst);
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.checks.fetch_add(1, Ordering::SeqCst);
		self.longest.fetch_max(password.len(), Ordering::SeqCst);
		self.inner.verify_password(password, hash)
	}
}

fn recording(
	db: &TestDb,
	options: IdentityOptions,
) -> (SignInManager<String, Users, Recording>, Recording) {
	let hasher = Recording::new();
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	(SignInManager::new(users, hasher.clone(), options), hasher)
}

#[tokio::test]
async fn every_added_password_check_applies() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool)
		.with_password_validator(Without::new("horse"))
		.with_password_validator(Without::new("acme"))
		.with_password_validator(Without::new("staple"));
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	for (password, broken) in [
		(COMMON, vec!["horse", "staple"]),
		("I have worked at acme for years", vec!["acme"]),
		("horse", vec!["at least 15", "horse"]),
	] {
		let reasons = reasons(users.create(&mut alice, password).await);
		assert_eq!(reasons.len(), broken.len(), "{reasons:?}");
		for (reason, word) in reasons.iter().zip(broken) {
			assert!(reason.contains(word), "{reasons:?}");
		}
	}
	assert!(users.find_by_name("alice").await.unwrap().is_none());
	users.create(&mut alice, PASSWORD).await.unwrap();
}

/// A host that registers users with one manager and changes passwords with another needs the same
/// rules in both.
#[tokio::test]
async fn a_sign_in_manager_made_from_an_identity_manager_shares_its_rules_and_its_limit() {
	#[derive(Clone)]
	struct Blocking {
		inner: FastHasher,
		closed: Arc<AtomicBool>,
		begun: Arc<AtomicBool>,
	}
	impl PasswordHasher for Blocking {
		fn hash_password(&self, password: &str) -> Result<String, String> {
			self.begun.store(true, Ordering::SeqCst);
			while self.closed.load(Ordering::SeqCst) {
				std::thread::sleep(std::time::Duration::from_millis(1));
			}
			self.inner.hash_password(password)
		}
		fn verify_password(
			&self,
			password: &str,
			hash: &str,
		) -> Result<PasswordVerificationResult, String> {
			self.inner.verify_password(password, hash)
		}
	}

	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.max_failed_attempts = 1;
	(options.hashing.max_concurrent, options.hashing.max_waiting) = (1, 0);
	let hasher = Blocking {
		inner: fast_hasher(),
		closed: Arc::default(),
		begun: Arc::default(),
	};
	let users = axum_identity::IdentityManager::with_options(
		UserAccountManager::new(Users::new(db.pool.clone())),
		hasher.clone(),
		options,
	)
	.with_password_validator(Without::new("horse"));
	let sign_in = SignInManager::from_identity_manager(users.clone());
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let changed = sign_in
		.change_password(session.expose(), PASSWORD, COMMON)
		.await;
	assert_eq!(
		reasons(changed.map(drop)),
		["password must not contain horse"]
	);

	// One place to hash for both.
	hasher.begun.store(false, Ordering::SeqCst);
	hasher.closed.store(true, Ordering::SeqCst);
	let occupied = tokio::spawn({
		let users = users.clone();
		async move { users.hash_password_async(PASSWORD).await }
	});
	while !hasher.begun.load(Ordering::SeqCst) {
		tokio::task::yield_now().await;
	}
	let attempt = sign_in.authenticate("alice", PASSWORD, true).await;
	hasher.closed.store(false, Ordering::SeqCst);
	assert!(matches!(attempt, Err(IdentityError::Busy)));
	occupied.await.unwrap().unwrap();

	let attempt = sign_in.authenticate("alice", "wrong", true).await.unwrap();
	assert_eq!(attempt.failure, Some(SignInFailure::LockedOut));
}

/// `Argon2PasswordHasher` and `BcryptPasswordHasher` refuse to make such hashes, but an import can
/// bring them. One guess at the user would then hold up everybody.
#[tokio::test]
async fn a_stored_hash_that_costs_too_much_is_refused_like_a_damaged_one() {
	let db = db!(migrated());
	let (sign_in, hasher) = recording(&db, IdentityOptions::default());
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let digest = "c2FsdHNhbHRzYWx0c2FsdA$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdHNhbHQ";
	let mut costly = vec![
		// Too much memory, and too much work with little of it.
		format!("$argon2id$v=19$m=1048584,t=1,p=1${digest}"),
		format!("$argon2id$v=19$m=8,t=524289,p=1${digest}"),
	];
	if cfg!(feature = "bcrypt") {
		costly.push(format!("$2b$17${}", "a".repeat(53)));
	}
	for hash in costly {
		let sql = format!("UPDATE user_accounts SET password_hash = '{hash}'");
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
		hasher.take();
		let attempt = sign_in.authenticate("alice", PASSWORD, false).await;
		let attempt = attempt.unwrap();
		assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{hash}");
		assert_eq!(attempt.failure, Some(SignInFailure::DamagedHash), "{hash}");
		// As much as for an unknown user: one hash with the settings of the host.
		assert_eq!(hasher.take(), (1, 1, PASSWORD.len()), "{hash}");
		let nobody = sign_in.authenticate("nobody", PASSWORD, false).await;
		assert_eq!(nobody.unwrap().result, attempt.result);
		assert_eq!(hasher.take(), (1, 0, PASSWORD.len()));
		// The host learns of it, and the session does not pay for it.
		let confirmed = sign_in.confirm_password(session.expose(), PASSWORD).await;
		assert!(matches!(confirmed, Err(IdentityError::PasswordHash(_))));
	}
	// The way out is a new password.
	let mut alice = users.find_by_id(&alice.id).await.unwrap().unwrap();
	users
		.set_password(&mut alice, OTHER_PASSWORD)
		.await
		.unwrap();
	let attempt = sign_in.authenticate("alice", OTHER_PASSWORD, true).await;
	assert_eq!(attempt.unwrap().result, SignInResult::Success);
}

/// An import that writes to the store does not go through `create`, which turns lockout on.
#[tokio::test]
async fn a_user_who_is_stored_without_the_manager_can_be_locked_out() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut imported = UserAccount::<String>::create("imported");
	imported.normalized_user_name = Some("IMPORTED".into());
	imported.password_hash = Some(fast_hasher().hash_password(PASSWORD).unwrap());
	let store = Users::new(db.pool.clone());
	store.create(&imported).await.unwrap();
	for i in 1..=5 {
		let attempt = sign_in.authenticate("imported", "wrong", true).await;
		let expected = if i < 5 {
			SignInFailure::WrongPassword
		} else {
			SignInFailure::LockedOut
		};
		assert_eq!(attempt.unwrap().failure, Some(expected), "{i}");
	}
	let attempt = sign_in.authenticate("imported", PASSWORD, true).await;
	assert_eq!(attempt.unwrap().result, SignInResult::InvalidCredentials);
}

/// Whoever is not signed in must not be able to make the server read megabytes.
#[tokio::test]
async fn a_session_is_checked_before_the_new_password() {
	let db = db!(migrated());
	let check = Without::new("horse");
	let sign_in = sign_in(&db.pool).with_password_validator(check.clone());
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	check.1.store(0, Ordering::SeqCst);
	let result = sign_in.change_password("nothing", PASSWORD, COMMON).await;
	assert!(matches!(result, Err(IdentityError::InvalidToken)));
	assert_eq!(check.1.load(Ordering::SeqCst), 0);
	// A refused new password still counts nothing, whatever the current one.
	for _ in 0..7 {
		for current in [PASSWORD, "wrong"] {
			let result = sign_in
				.change_password(session.expose(), current, COMMON)
				.await;
			assert_eq!(reasons(result.map(drop)).len(), 1);
		}
	}
	sign_in
		.change_password(session.expose(), PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
}

/// The checks of the host may be slow for megabytes, for example if they change the case.
#[tokio::test]
async fn nothing_reads_the_rest_of_a_new_password_that_is_too_long() {
	let db = db!(migrated());
	let check = Without::new("horse");
	let sign_in = sign_in(&db.pool).with_password_validator(check.clone());
	let users = sign_in.identity_manager();
	let long = "x".repeat(129);
	let reasons = reasons(users.validate_password(&long));
	assert_eq!(reasons, ["password must contain at most 128 characters"]);
	assert_eq!(check.1.load(Ordering::SeqCst), 0);
}

/// Copies of it would wait in the queue. It must look like any other wrong password.
#[tokio::test]
async fn an_endless_password_is_wrong_for_everyone_and_costs_one_hash() {
	const MOST: usize = 64 * 1024;
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.password.max_length = 20_000;
	options.password.required_unique_chars = 1;
	let (sign_in, hasher) = recording(&db, options.clone());
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	// Four bytes each, as many as the host allows: more than the limit for all others.
	let longest = "\u{1f511}".repeat(20_000);
	let mut bob = UserAccount::<String>::create("bob");
	users.create(&mut bob, &longest).await.unwrap();
	hasher.take();
	let attempt = sign_in.authenticate("bob", &longest, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
	assert_eq!(hasher.take(), (0, 1, longest.len()));

	// Without such a password in the options.
	options.password.max_length = 128;
	let (sign_in, hasher) = recording(&db, options);
	let users = sign_in.identity_manager();
	let fits = "x".repeat(MOST);
	let mut carol = UserAccount::<String>::create("carol");
	users.create(&mut carol, PASSWORD).await.unwrap();
	let sql = format!(
		"UPDATE user_accounts SET password_hash = '{}' WHERE user_name = 'carol'",
		fast_hasher().hash_password(&fits).unwrap()
	);
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
		.execute(&db.pool)
		.await
		.unwrap();
	hasher.take();
	let attempt = sign_in.authenticate("carol", &fits, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
	assert_eq!(hasher.take(), (0, 1, MOST));

	// What is hashed in its place is nobody's password, not even for someone who chose it.
	let mut dave = UserAccount::<String>::create("dave");
	users
		.create(&mut dave, "any password that will do")
		.await
		.unwrap();
	hasher.take();
	let endless = "x".repeat(MOST + 1);
	for (name, failure, work) in [
		("dave", SignInFailure::WrongPassword, (0, 1)),
		("alice", SignInFailure::WrongPassword, (0, 1)),
		("nobody", SignInFailure::UnknownUser, (1, 0)),
	] {
		let attempt = sign_in.authenticate(name, &endless, true).await.unwrap();
		assert_eq!(attempt.result, SignInResult::InvalidCredentials);
		assert_eq!(attempt.failure, Some(failure));
		let (made, checked, longest) = hasher.take();
		assert_eq!((made, checked), work, "{name}");
		assert!(longest < 100, "{name}: {longest}");
	}
	// Counted, like any other wrong one.
	let stored = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(stored.access_failed_count, 1);
	let confirmed = sign_in.confirm_password(session.expose(), &endless).await;
	assert!(matches!(confirmed, Err(IdentityError::PasswordMismatch)));
	assert!(!users.check_password_async(&alice, &endless).await.unwrap());
	assert!(hasher.take().2 < 100);
}

#[tokio::test]
async fn phone_numbers_that_no_message_can_go_to_are_refused() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let long = "1".repeat(257);
	for bad in [
		"+1555\r\nBcc: victim@example.com",
		"+1555\n",
		"+1555\0",
		"\u{1b}[2J",
		"+1555\u{2028}0100",
		&long,
	] {
		let mut new = UserAccount::<String>::create("new");
		new.phone_number = Some(bad.into());
		let created = users.create(&mut new, PASSWORD).await;
		assert!(matches!(created, Err(IdentityError::InvalidPhoneNumber)));
		assert!(users.find_by_name("new").await.unwrap().is_none());
	}
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	// No format of any country.
	for good in ["+1 (555) 010-0100", "0171/555 01 00", "555-0100 ext. 7", ""] {
		users
			.set_phone_number(&mut alice, Some(good))
			.await
			.unwrap();
	}
	let before = users.find_by_id(&alice.id).await.unwrap();
	for bad in ["+1555\r\n", "\0", &long] {
		let set = users.set_phone_number(&mut alice, Some(bad)).await;
		assert!(matches!(set, Err(IdentityError::InvalidPhoneNumber)));
		let mut changed = alice.clone();
		changed.phone_number = Some(bad.into());
		let updated = users.update(&mut changed).await;
		assert!(matches!(updated, Err(IdentityError::InvalidPhoneNumber)));
	}
	assert_eq!(users.find_by_id(&alice.id).await.unwrap(), before);
	// One that was stored before does not stop other changes.
	let sql = "UPDATE user_accounts SET phone_number = '+1555\n'";
	sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
	let mut alice = users.find_by_id(&alice.id).await.unwrap().unwrap();
	users
		.set_email(&mut alice, Some("alice@example.com"))
		.await
		.unwrap();
}

/// A mail program would read more than one address, or another one.
#[tokio::test]
async fn an_address_cannot_name_another_one() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	for bad in [
		"x,victim@example.com",
		"x;victim@example.com",
		"<victim@example.com>",
		"x:victim@example.com",
		"(x)victim@example.com",
		"\"victim\"@example.com",
		"vic\\tim@example.com",
		"victim@[192.0.2.1]",
	] {
		let result = users.set_email(&mut alice, Some(bad)).await;
		assert!(matches!(result, Err(IdentityError::InvalidEmail)), "{bad}");
	}
	for good in ["o'brien+list@example.com", "a!#$%&*/=?^_`{|}~-.b@b.co"] {
		users.set_email(&mut alice, Some(good)).await.unwrap();
	}
}

/// The check says so, and an attacker shows what it is about.
#[tokio::test]
async fn options_that_lift_the_lockout_are_reported() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.default_lockout_secs = 0;
	assert!(
		options
			.validate()
			.unwrap_err()
			.contains("default_lockout_secs")
	);
	let sign_in = sign_in_with(&db.pool, options);
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	for _ in 0..10 {
		let attempt = sign_in.authenticate("alice", "wrong", true).await.unwrap();
		assert_eq!(attempt.failure, Some(SignInFailure::WrongPassword));
	}
}
