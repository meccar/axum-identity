//! Changes made while a sign-in is checking the password (SEC-5, SEC-11, SEC-14).
//!
//! Hashing is where a sign-in spends its time, so [`PausingHasher`] stops there while the test
//! makes a change. The race is then the same on every run and every backend.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum_identity::core::abstractions::PasswordVerificationResult;
use axum_identity::core::abstractions::security::PasswordHasher;
use axum_identity::core::abstractions::user_account_store::UserAccountStore;
use axum_identity::{
	Argon2Options, Argon2PasswordHasher, IdentityError, IdentityOptions, SignInManager,
	SignInResult, TIdentityManager, TSignInManager, UserAccount, UserAccountManager,
};
use tokio::sync::oneshot;

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, fast_hasher, migrated, real_result,
	sign_in,
};

struct Gate {
	reached: oneshot::Sender<()>,
	resume: mpsc::Receiver<()>,
}

/// Stops once, after verifying the first password, until the test lets it continue.
#[derive(Clone)]
struct PausingHasher {
	inner: Argon2PasswordHasher,
	gate: Arc<Mutex<Option<Gate>>>,
	new_hashes: Arc<AtomicUsize>,
	checks: Arc<AtomicUsize>,
}

impl PasswordHasher for PausingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.new_hashes.fetch_add(1, Ordering::SeqCst);
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.checks.fetch_add(1, Ordering::SeqCst);
		let result = self.inner.verify_password(password, password_hash);
		let gate = self.gate.lock().unwrap().take();
		if let Some(gate) = gate {
			gate.reached.send(()).unwrap();
			// Lets the runtime's other tasks move off this thread while it waits.
			tokio::task::block_in_place(|| {
				gate.resume.recv_timeout(Duration::from_secs(30)).unwrap();
			});
		}
		result
	}
}

/// Signs alice in with `password`, running `change` after the password check and before the result.
async fn change_during_sign_in(
	db: &TestDb,
	password: &'static str,
	change: impl Future<Output = ()>,
) -> SignInResult {
	change_and_count_hashes(db, password, IdentityOptions::default(), change)
		.await
		.0
}

/// Like [`change_during_sign_in`], and returns how many new hashes the sign-in computed.
async fn change_and_count_hashes(
	db: &TestDb,
	password: &'static str,
	options: IdentityOptions,
	change: impl Future<Output = ()>,
) -> (SignInResult, usize) {
	let new_hashes = Arc::new(AtomicUsize::new(0));
	let checks = Arc::new(AtomicUsize::new(0));
	let (reached, wait_until_reached) = oneshot::channel();
	let (resume, wait_until_resumed) = mpsc::channel();
	let hasher = PausingHasher {
		inner: fast_hasher(),
		gate: Arc::new(Mutex::new(Some(Gate {
			reached,
			resume: wait_until_resumed,
		}))),
		new_hashes: new_hashes.clone(),
		checks: checks.clone(),
	};
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let sign_in = SignInManager::new(users, hasher, options);
	let attempt = tokio::spawn(async move { sign_in.authenticate("alice", password, true).await });
	wait_until_reached.await.unwrap();
	change.await;
	resume.send(()).unwrap();
	let result = real_result(&attempt.await.unwrap().unwrap());
	if result == SignInResult::LockedOut {
		// Starting again must not take longer for the right password.
		assert_eq!(checks.load(Ordering::SeqCst), 1);
	}
	(result, new_hashes.load(Ordering::SeqCst))
}

async fn register(sign_in: &SignIn) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create("alice");
	user.lockout_enabled = true;
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

/// Stores alice's password hashed with settings other than the ones `sign_in` uses.
async fn outdate_hash(sign_in: &SignIn, alice: &mut UserAccount<String>) {
	alice.password_hash = Some(outdated_hasher().hash_password(PASSWORD).unwrap());
	alice.security_stamp = Some("imported".into());
	sign_in.identity_manager().update(alice).await.unwrap();
}

fn outdated_hasher() -> Argon2PasswordHasher {
	let mut options = Argon2Options::default();
	options.memory_kib = 16;
	options.iterations = 1;
	Argon2PasswordHasher::new(options).unwrap()
}

async fn stored(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let users = sign_in.identity_manager();
	users.find_by_id(&user.id).await.unwrap().unwrap()
}

async fn attempt(sign_in: &SignIn, password: &str) -> SignInResult {
	let attempt = sign_in.authenticate("alice", password, true).await;
	real_result(&attempt.unwrap())
}

fn in_an_hour() -> i64 {
	let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
	i64::try_from(elapsed.as_secs()).unwrap() + 3600
}

async fn change_password(sign_in: &SignIn, user: &UserAccount<String>) {
	let mut user = stored(sign_in, user).await;
	let users = sign_in.identity_manager();
	users
		.change_password(&mut user, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
}

/// The new password works, the old one does not, and nothing else brought the old one back.
async fn assert_password_changed(sign_in: &SignIn) {
	assert_eq!(
		attempt(sign_in, PASSWORD).await,
		SignInResult::InvalidCredentials,
		"the old password works again"
	);
	assert_eq!(
		attempt(sign_in, OTHER_PASSWORD).await,
		SignInResult::Success,
		"the new password was lost"
	);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_password_is_refused_if_it_changes_during_sign_in() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	let result = change_during_sign_in(&db, PASSWORD, change_password(&sign_in, &alice)).await;
	assert_eq!(result, SignInResult::InvalidCredentials);
	assert_password_changed(&sign_in).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_guess_does_not_undo_a_password_change() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	let result = change_during_sign_in(&db, "wrong", change_password(&sign_in, &alice)).await;
	assert_eq!(result, SignInResult::InvalidCredentials);
	assert_password_changed(&sign_in).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn upgrading_a_hash_does_not_undo_a_password_change() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	outdate_hash(&sign_in, &mut alice).await;
	let result = change_during_sign_in(&db, PASSWORD, change_password(&sign_in, &alice)).await;
	assert_eq!(result, SignInResult::InvalidCredentials);
	assert_password_changed(&sign_in).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_removed_during_sign_in_is_refused() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let result = change_during_sign_in(&db, PASSWORD, async {
		let users = sign_in.identity_manager();
		users.remove_password(&mut alice).await.unwrap();
	})
	.await;
	assert_eq!(result, SignInResult::InvalidCredentials);
	assert_eq!(stored(&sign_in, &alice).await.password_hash, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_enabled_during_sign_in_applies() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let result = change_during_sign_in(&db, PASSWORD, async {
		let users = sign_in.identity_manager();
		users
			.set_two_factor_enabled(&mut alice, true)
			.await
			.unwrap();
	})
	.await;
	assert_eq!(result, SignInResult::RequiresTwoFactor);
	assert!(stored(&sign_in, &alice).await.two_factor_enabled);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_deleted_during_sign_in_is_refused() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for password in [PASSWORD, "wrong"] {
		let result = change_during_sign_in(&db, password, async {
			let users = sign_in.identity_manager();
			assert!(users.delete(&alice).await.unwrap());
		})
		.await;
		assert_eq!(result, SignInResult::InvalidCredentials);
		assert_eq!(
			attempt(&sign_in, PASSWORD).await,
			SignInResult::InvalidCredentials
		);
		let mut again = alice.clone();
		let users = sign_in.identity_manager();
		users.create(&mut again, PASSWORD).await.unwrap();
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_lockout_during_sign_in_applies_and_stays() {
	let db = db!(migrated());
	for password in [PASSWORD, "wrong"] {
		let sign_in = sign_in(&db.pool);
		let mut alice = register(&sign_in).await;
		let end = in_an_hour();
		let result = change_during_sign_in(&db, password, async {
			let users = sign_in.identity_manager();
			users.set_lockout_end(&mut alice, Some(end)).await.unwrap();
		})
		.await;
		assert_eq!(result, SignInResult::LockedOut, "{password}");
		assert_eq!(stored(&sign_in, &alice).await.lockout_end, Some(end));
		sign_in.identity_manager().delete(&alice).await.unwrap();
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_guess_is_refused_once_other_guesses_reach_the_limit() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	register(&sign_in).await;
	let result = change_during_sign_in(&db, PASSWORD, async {
		for _ in 0..5 {
			attempt(&sign_in, "wrong").await;
		}
	})
	.await;
	assert_eq!(result, SignInResult::LockedOut);
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_guesses_reach_the_limit() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	register(&sign_in).await;
	let mut guesses = tokio::task::JoinSet::new();
	for _ in 0..200 {
		let sign_in = sign_in.clone();
		guesses.spawn(async move { attempt(&sign_in, "wrong").await });
	}
	let results = guesses.join_all().await;
	let unlocked = results
		.iter()
		.filter(|result| **result == SignInResult::InvalidCredentials)
		.count();
	assert!(unlocked <= 4, "{unlocked} guesses came before the lockout");
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
}

/// The paused tests cover known interleavings; this one looks for others.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_password_never_returns_under_load() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.max_failed_attempts = 1_000_000;
	let sign_in = crate::common::sign_in_with(&db.pool, options);
	let alice = register(&sign_in).await;
	let (mut old, mut new) = (PASSWORD, OTHER_PASSWORD);
	for round in 0..100 {
		let mut attempts = tokio::task::JoinSet::new();
		for password in [old, "wrong", old, "wrong"] {
			let sign_in = sign_in.clone();
			attempts.spawn(async move { sign_in.password_sign_in("alice", password, true).await });
		}
		let users = sign_in.identity_manager();
		let mut user = stored(&sign_in, &alice).await;
		users.change_password(&mut user, old, new).await.unwrap();
		attempts.join_all().await;
		assert_eq!(
			attempt(&sign_in, old).await,
			SignInResult::InvalidCredentials,
			"round {round}"
		);
		assert_eq!(
			attempt(&sign_in, new).await,
			SignInResult::Success,
			"round {round}"
		);
		std::mem::swap(&mut old, &mut new);
	}
}

#[tokio::test]
async fn a_stale_update_changes_nothing() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	let mut stale = stored(&sign_in, &alice).await;
	change_password(&sign_in, &alice).await;
	let before = stored(&sign_in, &alice).await;
	let read_stamp = stale.concurrency_stamp.clone();
	let users = sign_in.identity_manager();
	for _ in 0..2 {
		let error = users
			.set_phone_number(&mut stale, Some("555-0100"))
			.await
			.unwrap_err();
		assert!(
			matches!(error, IdentityError::ConcurrencyFailure),
			"{error}"
		);
		assert_eq!(stored(&sign_in, &alice).await, before);
		// Still the stamp it was read with, so the copy does not look saved.
		assert_eq!(stale.concurrency_stamp, read_stamp);
	}
}

#[tokio::test]
async fn updating_a_deleted_user_is_an_error() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	users.delete(&alice).await.unwrap();
	let error = users.set_password(&mut alice, OTHER_PASSWORD).await;
	assert!(
		matches!(error, Err(IdentityError::UserNotFound)),
		"{error:?}"
	);
	assert_eq!(users.find_by_id(&alice.id).await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_can_be_replaced_only_once_from_the_same_state() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	let mut changes = tokio::task::JoinSet::new();
	for _ in 0..8 {
		let (sign_in, mut alice) = (sign_in.clone(), alice.clone());
		changes.spawn(async move {
			let users = sign_in.identity_manager();
			users
				.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
				.await
				.is_ok()
		});
	}
	let succeeded = changes
		.join_all()
		.await
		.into_iter()
		.filter(|ok| *ok)
		.count();
	assert_eq!(succeeded, 1);
}

#[tokio::test]
async fn an_unrelated_update_keeps_the_failure_count() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	for _ in 0..3 {
		attempt(&sign_in, "wrong").await;
	}
	let users = sign_in.identity_manager();
	users.set_phone_number(&mut alice, None).await.unwrap();
	assert_eq!(stored(&sign_in, &alice).await.access_failed_count, 3);
}

/// Two instances with different hash settings keep replacing each other's hash.
#[tokio::test(flavor = "multi_thread")]
async fn upgrading_hashes_does_not_block_a_password_change_or_other_sign_ins() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let other = SignInManager::new(users, outdated_hasher(), IdentityOptions::default());
	let users = sign_in.identity_manager();
	for _ in 0..10 {
		let before = stored(&sign_in, &alice).await.password_hash;
		let result = other.password_sign_in("alice", PASSWORD, true).await;
		assert_eq!(result.unwrap(), SignInResult::Success);
		assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
		assert_ne!(stored(&sign_in, &alice).await.password_hash, before);
	}
	// A hash upgrade during another sign-in does not disturb it.
	let result = change_during_sign_in(&db, PASSWORD, async {
		let result = other.password_sign_in("alice", PASSWORD, true).await;
		assert_eq!(result.unwrap(), SignInResult::Success);
	})
	.await;
	assert_eq!(result, SignInResult::Success);
	// `alice` was loaded before all of these sign-ins.
	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_password_changed(&sign_in).await;
}

/// Otherwise the response time tells a right guess from a wrong one during a lockout.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_right_guess_costs_no_extra_hash() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	outdate_hash(&sign_in, &mut alice).await;
	let (result, hashes) =
		change_and_count_hashes(&db, PASSWORD, IdentityOptions::default(), async {
			for _ in 0..5 {
				attempt(&sign_in, "wrong").await;
			}
		})
		.await;
	assert_eq!((result, hashes), (SignInResult::LockedOut, 0));
}

/// The owner must be able to act while someone else keeps guessing.
#[tokio::test]
async fn guessing_does_not_block_a_password_change() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	for _ in 0..5 {
		attempt(&sign_in, "wrong").await;
	}
	let mut current = stored(&sign_in, &alice).await;
	let users = sign_in.identity_manager();
	assert!(users.is_locked_out(&current));
	let error = users
		.change_password(&mut current, "wrong", OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::PasswordMismatch), "{error}");
	users
		.change_password(&mut current, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	alice = stored(&sign_in, &alice).await;
	users
		.set_lockout_end(&mut alice, Some(in_an_hour()))
		.await
		.unwrap();
	let error = users
		.change_password(&mut alice, OTHER_PASSWORD, PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::LockedOut), "{error}");
}

/// A user who keeps saving a profile must not be able to dodge it.
#[tokio::test]
async fn an_administrator_lockout_works_from_a_stale_copy() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut stale = register(&sign_in).await;
	let mut current = stale.clone();
	let users = sign_in.identity_manager();
	users
		.set_phone_number(&mut current, Some("555-0100"))
		.await
		.unwrap();
	let end = in_an_hour();
	users.set_lockout_end(&mut stale, Some(end)).await.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
	// Neither copy knows about the other's change, so neither can be saved and undo it.
	let locked = stored(&sign_in, &stale).await;
	for copy in [&mut current, &mut stale] {
		let error = users.set_phone_number(copy, None).await.unwrap_err();
		assert!(
			matches!(error, IdentityError::ConcurrencyFailure),
			"{error}"
		);
	}
	assert_eq!(locked.lockout_end, Some(end));
	assert_eq!(stored(&sign_in, &stale).await, locked);
	// A copy that was current stays usable.
	let mut current = locked;
	users
		.set_lockout_end(&mut current, Some(end + 1))
		.await
		.unwrap();
	assert_eq!(current, stored(&sign_in, &stale).await);
	users.set_phone_number(&mut current, None).await.unwrap();
	assert_eq!(stored(&sign_in, &stale).await.lockout_end, Some(end + 1));
	users.delete(&stale).await.unwrap();
	let error = users.set_lockout_end(&mut stale, None).await.unwrap_err();
	assert!(matches!(error, IdentityError::UserNotFound), "{error}");
}

/// The new hash is computed after the sign-in was accepted, so the password can change first.
#[tokio::test]
async fn a_late_hash_upgrade_does_not_restore_an_old_password() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let verified = alice.clone();
	sign_in
		.identity_manager()
		.set_password(&mut alice, OTHER_PASSWORD)
		.await
		.unwrap();
	let hash = outdated_hasher().hash_password(PASSWORD).unwrap();
	let store = Users::new(db.pool.clone());
	assert!(!store.upgrade_password_hash(&verified, &hash).await.unwrap());
	assert_password_changed(&sign_in).await;
}

#[tokio::test]
async fn an_administrator_lockout_stops_a_password_change_from_a_stale_copy() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut stale = register(&sign_in).await;
	let users = sign_in.identity_manager();
	let mut current = stale.clone();
	users
		.set_lockout_end(&mut current, Some(in_an_hour()))
		.await
		.unwrap();
	let before = stored(&sign_in, &stale).await;
	let error = users
		.change_password(&mut stale, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::LockedOut), "{error}");
	assert_eq!(stored(&sign_in, &stale).await, before);
	users.set_lockout_end(&mut stale, None).await.unwrap();
	// This copy still says locked.
	users
		.change_password(&mut current, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_password_changed(&sign_in).await;
}

/// Changes written with SQL, which do not renew the security stamp.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_notices_every_kind_of_change() {
	for (change, expected) in [
		(
			"UPDATE user_accounts SET lockout_end = 9999999999",
			SignInResult::LockedOut,
		),
		(
			"UPDATE user_accounts SET two_factor_enabled = TRUE, concurrency_stamp = 'new'",
			SignInResult::RequiresTwoFactor,
		),
	] {
		let db = db!(migrated());
		register(&sign_in(&db.pool)).await;
		let result = change_during_sign_in(&db, PASSWORD, async {
			sqlx::raw_sql(change).execute(&db.pool).await.unwrap();
		})
		.await;
		assert_eq!(result, expected, "{change}");
	}
}

/// The right password of an unconfirmed account gives `NotAllowed`, so it has to pass the lockout
/// check at the same moment as a successful sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn a_right_guess_at_an_unconfirmed_account_is_hidden_once_it_is_locked() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	register(&sign_in).await;
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let lock = async {
		for _ in 0..5 {
			attempt(&sign_in, "wrong").await;
		}
	};
	let (result, _) = change_and_count_hashes(&db, PASSWORD, options, lock).await;
	assert_eq!(result, SignInResult::LockedOut);
}
