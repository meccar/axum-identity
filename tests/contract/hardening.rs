//! What a stranger can learn from a sign-in (SEC-3), and where and how often passwords are hashed
//! (SEC-9).
//!
//! These tests count calls to the hasher instead of measuring time, so they give the same answer
//! on a busy machine.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use axum_identity::core::abstractions::security::PasswordHasher;
use axum_identity::core::abstractions::{
	PasswordVerificationResult, internal::PageRequest, repository::Repository,
};
use axum_identity::{
	IdentityError, IdentityOptions, SignInAttempt, SignInFailure, SignInManager, SignInResult,
	TIdentityManager, TSignInManager, UserAccount, UserAccountManager,
};
use tokio::task::JoinSet;

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, TestDb, Users, db, fast_hasher, migrated,
	outdated_hasher, sign_in,
};

type SignInWith<H> = SignInManager<String, Users, H>;

fn manager<H: PasswordHasher + Clone + 'static>(
	db: &TestDb,
	hasher: H,
	options: IdentityOptions,
) -> SignInWith<H> {
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	SignInManager::new(users, hasher, options)
}

async fn register(db: &TestDb, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

/// Counts the expensive calls.
#[derive(Clone)]
struct CountingHasher(FastHasher, Arc<AtomicUsize>);

impl PasswordHasher for CountingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		self.0.verify_password(password, password_hash)
	}
}

/// Creates one user for each state an account can be in, all with the password `PASSWORD`.
async fn users_in_every_state(db: &TestDb) {
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	for name in ["confirmed", "unconfirmed", "guessed", "banned", "external"] {
		let mut user = register(db, name).await;
		match name {
			"confirmed" => {
				user.email = Some("confirmed@example.com".into());
				users.update(&mut user).await.unwrap();
				users.confirm_email_without_proof(&mut user).await.unwrap();
			}
			"guessed" => {
				for _ in 0..5 {
					users.access_failed(&mut user).await.unwrap();
				}
			}
			"banned" => users
				.set_lockout_end(&mut user, Some(i64::MAX))
				.await
				.unwrap(),
			"external" => users.remove_password(&mut user).await.unwrap(),
			_ => {}
		}
	}
}

#[tokio::test]
async fn every_refusal_looks_the_same_and_costs_one_hash() {
	let db = db!(migrated());
	users_in_every_state(&db).await;
	let calls = Arc::new(AtomicUsize::new(0));
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let hasher = CountingHasher(fast_hasher(), calls.clone());
	let sign_in = manager(&db, hasher, options);
	for (name, password, failure) in [
		("nobody", PASSWORD, SignInFailure::UnknownUser),
		("", PASSWORD, SignInFailure::UnknownUser),
		("confirmed", "wrong", SignInFailure::WrongPassword),
		("unconfirmed", "wrong", SignInFailure::WrongPassword),
		("external", PASSWORD, SignInFailure::WrongPassword),
		("guessed", "wrong", SignInFailure::LockedOut),
		("guessed", PASSWORD, SignInFailure::LockedOut),
		("banned", "wrong", SignInFailure::LockedOut),
		("banned", PASSWORD, SignInFailure::LockedOut),
	] {
		for lockout_on_failure in [true, false] {
			calls.store(0, Ordering::SeqCst);
			let attempt = sign_in.authenticate(name, password, lockout_on_failure);
			let attempt = attempt.await.unwrap();
			assert_eq!(calls.load(Ordering::SeqCst), 1, "{name} {password}");
			assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{name}");
			assert_eq!(attempt.failure, Some(failure), "{name} {password}");
			assert_eq!(attempt.user, None, "{name}");
			let result = sign_in.password_sign_in(name, password, false).await;
			assert_eq!(result.unwrap(), SignInResult::InvalidCredentials, "{name}");
		}
	}
	// Whoever knows the password may learn that a confirmation is missing.
	calls.store(0, Ordering::SeqCst);
	let attempt = sign_in.authenticate("unconfirmed", PASSWORD, true).await;
	let attempt = attempt.unwrap();
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert_eq!(attempt.result, SignInResult::NotAllowed);
	assert_eq!(attempt.failure, Some(SignInFailure::NotAllowed));
	assert_eq!(attempt.user, None);
	let attempt = sign_in.authenticate("confirmed", PASSWORD, true).await;
	let attempt = attempt.unwrap();
	assert_eq!(calls.load(Ordering::SeqCst), 2);
	assert_eq!(attempt.result, SignInResult::Success);
	assert_eq!(attempt.failure, None);
}

async fn guess(sign_in: &SignInWith<FastHasher>, password: &str) -> SignInAttempt<String> {
	sign_in.authenticate("alice", password, true).await.unwrap()
}

/// `NotAllowed` confirms a password, so without these rules it would allow endless guessing.
#[tokio::test]
async fn guesses_at_an_unconfirmed_account_are_counted_and_lock_it() {
	let db = db!(migrated());
	let alice = register(&db, "alice").await;
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let sign_in = manager(&db, fast_hasher(), options);
	for _ in 0..3 {
		guess(&sign_in, "wrong").await;
	}
	// Does not clear the count: the sign-in did not succeed.
	assert_eq!(
		guess(&sign_in, PASSWORD).await.result,
		SignInResult::NotAllowed
	);
	let users = sign_in.identity_manager();
	let stored = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(stored.access_failed_count, 3);
	for _ in 0..2 {
		guess(&sign_in, "wrong").await;
	}
	let refused = guess(&sign_in, PASSWORD).await;
	assert_eq!(refused.result, SignInResult::InvalidCredentials);
	assert_eq!(refused.failure, Some(SignInFailure::LockedOut));
}

/// Attempts during a lockout must leave no trace, or strangers could extend one.
#[tokio::test]
async fn refused_attempts_change_nothing_during_a_lockout() {
	let db = db!(migrated());
	users_in_every_state(&db).await;
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	for name in ["guessed", "banned"] {
		let before = users.find_by_name(name).await.unwrap();
		for password in ["wrong", PASSWORD, "wrong", "wrong", "wrong", "wrong"] {
			sign_in.authenticate(name, password, true).await.unwrap();
		}
		sign_in.authenticate("nobody", "wrong", true).await.unwrap();
		assert_eq!(users.find_by_name(name).await.unwrap(), before, "{name}");
	}
	let page = PageRequest::new(1, 10);
	let page = Users::new(db.pool.clone()).find_page(&page).await.unwrap();
	assert_eq!(page.total, 5, "no user appears for an unknown name");
}

/// Strangers get the usual answer, and the reason is in the diagnosis.
#[tokio::test]
async fn a_damaged_hash_looks_like_a_wrong_password() {
	let db = db!(migrated());
	register(&db, "alice").await;
	let sign_in = manager(&db, fast_hasher(), IdentityOptions::default());
	for hash in ["$argon2id$v=19$broken", "$2y$10$short", "$pbkdf2$1$abc", ""] {
		let users = sign_in.identity_manager();
		let mut alice = users.find_by_name("alice").await.unwrap().unwrap();
		alice.password_hash = Some(hash.into());
		alice.security_stamp = Some(hash.into());
		users.update(&mut alice).await.unwrap();
		let attempt = guess(&sign_in, PASSWORD).await;
		assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{hash}");
		assert_eq!(attempt.failure, Some(SignInFailure::DamagedHash), "{hash}");
	}
	// They count, like any other failure.
	let last = guess(&sign_in, PASSWORD).await;
	assert_eq!(last.failure, Some(SignInFailure::LockedOut));
}

/// Counts the hashes that the manager asks for. The check itself is not counted: with a hash that
/// cannot be read it is over at once.
#[derive(Clone)]
struct NewHashes(FastHasher, Arc<AtomicUsize>);

impl PasswordHasher for NewHashes {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.0.verify_password(password, password_hash)
	}
}

/// The refusal must not come sooner than for someone who does not exist, and only the host learns
/// what is wrong (IMP-5).
#[tokio::test]
async fn an_unsupported_hash_is_hidden_from_strangers_and_an_error_for_the_host() {
	let db = db!(migrated());
	register(&db, "alice").await;
	let calls = Arc::new(AtomicUsize::new(0));
	let hasher = NewHashes(fast_hasher(), calls.clone());
	let sign_in = manager(&db, hasher, IdentityOptions::default());
	let users = sign_in.identity_manager();
	let session = {
		let alice = users.find_by_name("alice").await.unwrap().unwrap();
		sign_in.create_session(&alice).await.unwrap()
	};
	for hash in ["$pbkdf2$1$abc", "$argon2i$v=19$m=16,t=1,p=1$YQ$YQ", "plain"] {
		// Not through the manager, which would end the session.
		sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
			"UPDATE user_accounts SET password_hash = '{hash}'"
		)))
		.execute(&db.pool)
		.await
		.unwrap();
		for (name, failure) in [
			("alice", SignInFailure::DamagedHash),
			("nobody", SignInFailure::UnknownUser),
		] {
			calls.store(0, Ordering::SeqCst);
			let attempt = sign_in.authenticate(name, PASSWORD, false).await.unwrap();
			assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{hash}");
			assert_eq!(attempt.failure, Some(failure), "{hash}");
			assert_eq!(calls.load(Ordering::SeqCst), 1, "{name} {hash}");
		}

		let mut alice = users.find_by_name("alice").await.unwrap().unwrap();
		let errors = [
			users.verify_password_async(PASSWORD, hash).await.err(),
			users.check_password_async(&alice, PASSWORD).await.err(),
			users
				.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
				.await
				.err(),
		];
		for error in errors {
			let Some(IdentityError::PasswordHash(reason)) = error else {
				panic!("{hash}: {error:?}");
			};
			assert!(!reason.contains(hash), "the hash is secret: {reason}");
		}
		// It is not the fault of the user, so no attempt is used up and the session goes on.
		for _ in 0..6 {
			let error = sign_in.confirm_password(session.expose(), PASSWORD).await;
			assert!(
				matches!(error, Err(IdentityError::PasswordHash(_))),
				"{error:?}"
			);
		}
	}

	let mut alice = users.find_by_name("alice").await.unwrap().unwrap();
	let token = users.generate_password_reset_token(&alice).await.unwrap();
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	let result = sign_in.password_sign_in("alice", OTHER_PASSWORD, true);
	assert_eq!(result.await.unwrap(), SignInResult::Success);
}

/// Fails at everything, like a hashing service that is down.
#[derive(Clone)]
struct BrokenHasher;

impl PasswordHasher for BrokenHasher {
	fn hash_password(&self, _: &str) -> Result<String, String> {
		Err("down".into())
	}

	fn verify_password(&self, _: &str, _: &str) -> Result<PasswordVerificationResult, String> {
		Err("down".into())
	}
}

#[tokio::test]
async fn a_broken_hasher_fails_alike_for_known_and_unknown_users() {
	let db = db!(migrated());
	users_in_every_state(&db).await;
	let sign_in = manager(&db, BrokenHasher, IdentityOptions::default());
	for name in ["nobody", "confirmed", "guessed", "banned", "external"] {
		let error = sign_in
			.authenticate(name, PASSWORD, true)
			.await
			.unwrap_err();
		assert!(matches!(error, IdentityError::PasswordHash(_)), "{error}");
	}
}

/// Every call waits until the test lets it go on, so a call on an async thread is stuck.
#[derive(Clone)]
struct WaitingHasher {
	inner: FastHasher,
	/// How many calls are waiting, and how many may go on.
	state: Arc<(Mutex<(usize, usize)>, Condvar)>,
	/// How long a call waits before it reports a blocked runtime.
	limit: Duration,
}

impl WaitingHasher {
	fn new() -> Self {
		Self {
			inner: fast_hasher(),
			state: Arc::default(),
			limit: Duration::from_secs(5),
		}
	}

	fn wait(&self) -> Result<(), String> {
		let (state, changed) = &*self.state;
		let mut state = state.lock().unwrap();
		state.0 += 1;
		let (mut state, timeout) = changed
			.wait_timeout_while(state, self.limit, |state| state.1 == 0)
			.unwrap();
		state.0 -= 1;
		if timeout.timed_out() {
			return Err("the runtime was blocked".into());
		}
		state.1 -= 1;
		Ok(())
	}

	fn waiting(&self) -> usize {
		self.state.0.lock().unwrap().0
	}

	fn release(&self, calls: usize) {
		self.state.0.lock().unwrap().1 += calls;
		self.state.1.notify_all();
	}

	/// Waits until exactly `count` calls have started and stay blocked.
	async fn started(&self, count: usize) {
		for _ in 0..5000 {
			if self.waiting() == count {
				return;
			}
			tokio::time::sleep(Duration::from_millis(1)).await;
		}
		panic!("{} calls wait instead of {count}", self.waiting());
	}
}

impl PasswordHasher for WaitingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.wait()?;
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.wait()?;
		self.inner.verify_password(password, password_hash)
	}
}

/// Runs `operation` on the only thread there is. While each of its `calls` to the hasher waits,
/// other tasks have to run, and the database connections have to be free.
async fn never_blocks<T>(
	db: &TestDb,
	hasher: &WaitingHasher,
	calls: usize,
	operation: impl Future<Output = T>,
) -> T {
	let others = async {
		for _ in 0..calls {
			hasher.started(1).await;
			let mut connections = Vec::new();
			for _ in 0..db.pool.options().get_max_connections() {
				let connection = tokio::time::timeout(Duration::from_secs(5), db.pool.acquire());
				connections.push(connection.await.expect("a free connection").unwrap());
			}
			drop(connections);
			hasher.release(1);
		}
	};
	let (result, ()) = tokio::join!(operation, others);
	assert_eq!(hasher.waiting(), 0);
	result
}

#[tokio::test]
async fn no_operation_hashes_on_the_async_thread_or_holds_a_connection() {
	let db = db!(migrated());
	let hasher = WaitingHasher::new();
	let sign_in = manager(&db, hasher.clone(), IdentityOptions::default());
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	let created = users.create(&mut alice, PASSWORD);
	never_blocks(&db, &hasher, 1, created).await.unwrap();

	for (name, password, expected) in [
		("alice", PASSWORD, SignInResult::Success),
		("alice", "wrong", SignInResult::InvalidCredentials),
		("nobody", PASSWORD, SignInResult::InvalidCredentials),
	] {
		let attempt = sign_in.password_sign_in(name, password, true);
		let result = never_blocks(&db, &hasher, 1, attempt).await;
		assert_eq!(result.unwrap(), expected);
	}
	let change = users.change_password(&mut alice, PASSWORD, OTHER_PASSWORD);
	never_blocks(&db, &hasher, 2, change).await.unwrap();
	let set = users.set_password(&mut alice, PASSWORD);
	never_blocks(&db, &hasher, 1, set).await.unwrap();
	users.remove_password(&mut alice).await.unwrap();
	let add = users.add_password(&mut alice, PASSWORD);
	never_blocks(&db, &hasher, 1, add).await.unwrap();
	let token = users.generate_password_reset_token(&alice).await.unwrap();
	let reset = users.reset_password(&mut alice, token.expose(), OTHER_PASSWORD);
	never_blocks(&db, &hasher, 1, reset).await.unwrap();
	let check = users.check_password_async(&alice, OTHER_PASSWORD);
	assert!(never_blocks(&db, &hasher, 1, check).await.unwrap());
	let check = users.check_password_async(&alice, PASSWORD);
	assert!(!never_blocks(&db, &hasher, 1, check).await.unwrap());
	let hash = users.hash_password_async(PASSWORD);
	let hash = never_blocks(&db, &hasher, 1, hash).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let confirm = sign_in.confirm_password(session.expose(), OTHER_PASSWORD);
	let session = never_blocks(&db, &hasher, 1, confirm).await.unwrap();
	let change = sign_in.change_password(session.expose(), OTHER_PASSWORD, PASSWORD);
	never_blocks(&db, &hasher, 2, change).await.unwrap();
	let verify = users.verify_password_async(PASSWORD, &hash);
	let result = never_blocks(&db, &hasher, 1, verify).await.unwrap();
	assert_eq!(result, PasswordVerificationResult::Success);
}

#[tokio::test]
async fn upgrading_a_hash_at_sign_in_does_not_block_either() {
	let db = db!(migrated());
	let old = outdated_hasher();
	let mut alice = UserAccount::<String>::create("alice");
	let before = manager(&db, old.clone(), IdentityOptions::default());
	let users = before.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();

	let hasher = WaitingHasher::new();
	let sign_in = manager(&db, hasher.clone(), IdentityOptions::default());
	let attempt = sign_in.password_sign_in("alice", PASSWORD, true);
	// One call checks the password, and one makes the new hash.
	let result = never_blocks(&db, &hasher, 2, attempt).await;
	assert_eq!(result.unwrap(), SignInResult::Success);
	let stored = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_ne!(stored.password_hash, alice.password_hash);
	let result = old.verify_password(PASSWORD, stored.password_hash.as_deref().unwrap());
	assert_eq!(
		result.unwrap(),
		PasswordVerificationResult::SuccessRehashNeeded
	);
}

#[tokio::test]
async fn async_checks_apply_the_policy_and_the_lockout() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&db, "alice").await;
	let error = users.hash_password_async("weak").await.unwrap_err();
	assert!(matches!(error, IdentityError::PasswordValidation(_)));
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let error = users.check_password_async(&alice, PASSWORD).await;
	assert!(matches!(error, Err(IdentityError::LockedOut)), "{error:?}");
	alice.lockout_end = None;
	alice.password_hash = None;
	assert!(!users.check_password_async(&alice, PASSWORD).await.unwrap());
}

/// Clones share one limit, and it also counts requests that were given up while hashing.
#[tokio::test]
async fn only_so_many_passwords_are_hashed_at_once() {
	let db = db!(migrated());
	register(&db, "alice").await;
	let hasher = WaitingHasher::new();
	let mut options = IdentityOptions::default();
	options.hashing.max_concurrent = 2;
	let sign_in = manager(&db, hasher.clone(), options);
	let start = |tasks: &mut JoinSet<SignInResult>, count: usize| {
		for task in 0..count {
			let sign_in = sign_in.clone();
			let name = if task % 2 == 0 { "alice" } else { "nobody" };
			tasks.spawn(async move {
				let result = sign_in.password_sign_in(name, "wrong", false).await;
				result.unwrap()
			});
		}
	};
	let settle = async || tokio::time::sleep(Duration::from_millis(100)).await;

	let mut abandoned = JoinSet::new();
	start(&mut abandoned, 10);
	hasher.started(2).await;
	settle().await;
	assert_eq!(hasher.waiting(), 2, "more than the limit");
	// Two of these are hashing and eight are in the queue.
	abandoned.shutdown().await;

	let mut tasks = JoinSet::new();
	start(&mut tasks, 6);
	settle().await;
	assert_eq!(hasher.waiting(), 2, "an abandoned hash still takes a place");
	assert!(tasks.try_join_next().is_none());
	// Enough for the two abandoned ones that had started and these six, and none of the queue.
	for released in 1..=8_usize {
		hasher.release(1);
		hasher.started(2.min(8 - released)).await;
	}
	let results = tasks.join_all().await;
	assert_eq!(results, [SignInResult::InvalidCredentials; 6]);
	assert_eq!(hasher.waiting(), 0, "the abandoned queue is gone");
}

/// A full queue must refuse everyone alike, at once, and count nothing.
#[tokio::test]
async fn a_full_queue_refuses_known_and_unknown_users_alike() {
	let db = db!(migrated());
	users_in_every_state(&db).await;
	register(&db, "damaged").await;
	sqlx::raw_sql(
		"UPDATE user_accounts SET password_hash = '$argon2id$' WHERE user_name = 'damaged'",
	)
	.execute(&db.pool)
	.await
	.unwrap();
	let mut hasher = WaitingHasher::new();
	// Longer than all attempts below together, even on a busy machine: the queue has to stay full.
	hasher.limit = Duration::from_secs(120);
	let mut options = IdentityOptions::default();
	options.hashing.max_concurrent = 1;
	// So one call that has started fills it. How many may wait is tested in `hashing.rs`.
	options.hashing.max_waiting = 0;
	let sign_in = manager(&db, hasher.clone(), options);
	let users = sign_in.identity_manager();
	let mut before = users.find_by_name("confirmed").await.unwrap().unwrap();
	let session = sign_in.create_session(&before).await.unwrap();
	let other = sign_in.clone();
	let running =
		tokio::spawn(async move { other.password_sign_in("nobody", "wrong", true).await });
	hasher.started(1).await;
	for name in [
		"nobody",
		"confirmed",
		"unconfirmed",
		"guessed",
		"banned",
		"external",
		"damaged",
	] {
		for password in ["wrong", PASSWORD] {
			let attempt = sign_in.authenticate(name, password, true);
			let attempt = tokio::time::timeout(Duration::from_secs(30), attempt).await;
			let error = attempt.expect("an answer at once").unwrap_err();
			assert!(matches!(error, IdentityError::Busy), "{name}: {error}");
		}
	}
	for _ in 0..6 {
		let error = sign_in.confirm_password(session.expose(), "wrong").await;
		assert!(matches!(error, Err(IdentityError::Busy)), "{error:?}");
	}
	let error = users
		.change_password(&mut before, PASSWORD, OTHER_PASSWORD)
		.await;
	assert!(matches!(error, Err(IdentityError::Busy)), "{error:?}");
	hasher.release(1);
	let result = running.await.unwrap();
	assert_eq!(result.unwrap(), SignInResult::InvalidCredentials);
	let after = users.find_by_name("confirmed").await.unwrap().unwrap();
	assert_eq!(after, before, "nothing was counted or changed");
	hasher.release(2);
	let attempt = sign_in.authenticate("confirmed", PASSWORD, true).await;
	assert_eq!(attempt.unwrap().result, SignInResult::Success);
	// Not even the database is asked while the queue is full, so the time tells nothing either.
	let blocked = WaitingHasher::new();
	let database = db.second_pool().await;
	let users = UserAccountManager::new(Users::new(database.clone()));
	let mut options = IdentityOptions::default();
	(options.hashing.max_concurrent, options.hashing.max_waiting) = (1, 0);
	let full = SignInManager::new(users, blocked.clone(), options);
	let other = full.clone();
	let running =
		tokio::spawn(async move { other.password_sign_in("nobody", "wrong", true).await });
	blocked.started(1).await;
	database.close().await;
	let error = full.authenticate("confirmed", PASSWORD, true).await;
	assert!(matches!(error, Err(IdentityError::Busy)), "{error:?}");
	blocked.release(1);
	running.await.unwrap().unwrap_err();
	blocked.release(1);
	let error = full.authenticate("confirmed", PASSWORD, true).await;
	assert!(matches!(error, Err(IdentityError::Store(_))), "{error:?}");
	// The refused ones were not counted in the session either.
	let renewed = sign_in.confirm_password(session.expose(), PASSWORD).await;
	assert!(renewed.is_ok(), "{renewed:?}");
}

/// Records which password each call to the hasher is about.
#[derive(Clone)]
struct RecordingHasher {
	inner: WaitingHasher,
	passwords: Arc<Mutex<Vec<String>>>,
}

impl PasswordHasher for RecordingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.passwords.lock().unwrap().push(password.into());
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.passwords.lock().unwrap().push(password.into());
		self.inner.verify_password(password, password_hash)
	}
}

/// Two steps are needed for a damaged hash. If it gave up its place between them, others could take
/// it, and only a user who exists would then be refused as `Busy`.
#[tokio::test]
async fn a_damaged_hash_keeps_its_place_in_the_queue() {
	let db = db!(migrated());
	register(&db, "damaged").await;
	sqlx::raw_sql("UPDATE user_accounts SET password_hash = '$argon2id$'")
		.execute(&db.pool)
		.await
		.unwrap();
	let hasher = RecordingHasher {
		inner: WaitingHasher::new(),
		passwords: Arc::default(),
	};
	let mut options = IdentityOptions::default();
	options.hashing.max_concurrent = 1;
	let sign_in = manager(&db, hasher.clone(), options);
	let mut attempts = JoinSet::new();
	for (name, password) in [("damaged", "first"), ("nobody", "second")] {
		let sign_in = sign_in.clone();
		attempts.spawn(async move { sign_in.password_sign_in(name, password, true).await });
		hasher.inner.started(1).await;
		// Long enough for the second to reach the queue.
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	hasher.inner.release(3);
	for result in attempts.join_all().await {
		assert_eq!(result.unwrap(), SignInResult::InvalidCredentials);
	}
	let passwords = hasher.passwords.lock().unwrap().clone();
	assert_eq!(passwords, ["first", "first", "second"]);
}

/// A flood of sign-ins may keep others from signing in, but not from anything else.
#[cfg(feature = "web")]
#[tokio::test]
async fn a_full_queue_is_a_503_and_other_routes_answer() {
	use axum::body::Body;
	use axum::extract::State;
	use axum::http::{Request, StatusCode, header};
	use axum::middleware::from_fn_with_state;
	use axum::routing::{get, post};
	use axum_identity::web::auth::{AuthenticatedUser, authenticate};
	use tower::ServiceExt;

	type SignIn = SignInWith<WaitingHasher>;
	async fn login(
		State(sign_in): State<SignIn>,
		name: String,
	) -> Result<&'static str, IdentityError<sqlx::Error>> {
		sign_in.password_sign_in(&name, "wrong", true).await?;
		Ok("answered")
	}
	async fn me(AuthenticatedUser(user): AuthenticatedUser) -> String {
		user.id().clone()
	}

	let db = db!(migrated());
	let alice = register(&db, "alice").await;
	let mut hasher = WaitingHasher::new();
	hasher.limit = Duration::from_secs(120);
	let mut options = IdentityOptions::default();
	options.hashing.max_concurrent = 1;
	options.hashing.max_waiting = 0;
	let sign_in = manager(&db, hasher.clone(), options);
	let token = sign_in.create_session(&alice).await.unwrap();
	let app = axum::Router::new()
		.route("/login", post(login))
		.route("/me", get(me))
		.layer(from_fn_with_state(sign_in.clone(), authenticate::<SignIn>))
		.with_state(sign_in);
	let login = |name: &'static str| {
		let request = Request::post("/login").body(Body::from(name)).unwrap();
		app.clone().oneshot(request)
	};
	let first = tokio::spawn(login("nobody"));
	hasher.started(1).await;
	let mut bodies = Vec::new();
	for name in ["alice", "nobody"] {
		let response = login(name).await.unwrap();
		assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
		assert_eq!(response.headers()[header::RETRY_AFTER], "1");
		let body = axum::body::to_bytes(response.into_body(), 4096).await;
		bodies.push(body.unwrap());
	}
	assert_eq!(bodies[0], bodies[1]);
	let request = Request::get("/me")
		.header(header::AUTHORIZATION, format!("Bearer {}", token.expose()))
		.body(Body::empty())
		.unwrap();
	let response = app.clone().oneshot(request).await.unwrap();
	assert_eq!(response.status(), StatusCode::OK);
	hasher.release(1);
	assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
}

/// A client that hangs up must not make room for more work than the limit allows.
#[tokio::test]
async fn an_abandoned_request_keeps_its_place_until_its_hash_is_done() {
	let db = db!(migrated());
	register(&db, "alice").await;
	let hasher = WaitingHasher::new();
	let mut options = IdentityOptions::default();
	(options.hashing.max_concurrent, options.hashing.max_waiting) = (1, 1);
	let sign_in = manager(&db, hasher.clone(), options);
	let start = || {
		let sign_in = sign_in.clone();
		tokio::spawn(async move { sign_in.password_sign_in("alice", PASSWORD, true).await })
	};
	let running = start();
	hasher.started(1).await;
	running.abort();
	assert!(running.await.unwrap_err().is_cancelled());
	// It still computes, so there is room for one more to wait, but not for two.
	let waiting = start();
	let mut full = false;
	for _ in 0..500 {
		tokio::time::sleep(Duration::from_millis(1)).await;
		if waiting.is_finished() {
			break;
		}
		// The first moments of `waiting` may not have passed yet.
		let users = sign_in.identity_manager();
		let one_more = users.verify_password_async(PASSWORD, "$argon2id$");
		let one_more = tokio::time::timeout(Duration::from_millis(1), one_more).await;
		if matches!(one_more, Ok(Err(IdentityError::Busy))) {
			full = true;
			break;
		}
	}
	assert!(full, "the abandoned request has given up its place");
	assert_eq!(hasher.waiting(), 1, "only one hash may run");
	// One that only waits gives up its place at once.
	waiting.abort();
	assert!(waiting.await.unwrap_err().is_cancelled());
	hasher.release(2);
	let result = start().await.unwrap();
	assert_eq!(result.unwrap(), SignInResult::Success);
	let users = sign_in.identity_manager();
	let alice = users.find_by_name("alice").await.unwrap().unwrap();
	assert_eq!(alice.access_failed_count, 0);
}
