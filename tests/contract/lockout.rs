//! The two kinds of lockout: automatic, after failed sign-ins (`auto_lockout_end`), and set by an
//! administrator (`lockout_end`). Parallel attempts are in `races.rs`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::{
	IdentityError, IdentityOptions, SignInResult, TIdentityManager, TSignInManager, UserAccount,
};

use crate::common::{
	PASSWORD, SignIn, TestDb, Users, db, migrated, real_result, sign_in, sign_in_with,
};

fn now() -> i64 {
	let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
	i64::try_from(elapsed.as_secs()).unwrap()
}

async fn register(sign_in: &SignIn) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create("alice");
	user.lockout_enabled = true;
	sign_in
		.identity_manager()
		.create(&mut user, PASSWORD)
		.await
		.unwrap();
	user
}

async fn attempt(sign_in: &SignIn, password: &str) -> SignInResult {
	let attempt = sign_in.authenticate("alice", password, true).await;
	real_result(&attempt.unwrap())
}

#[tokio::test]
async fn the_fifth_failure_locks_the_account() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..4 {
		assert_eq!(
			attempt(&sign_in, "wrong").await,
			SignInResult::InvalidCredentials
		);
	}
	let before = now();
	assert_eq!(attempt(&sign_in, "wrong").await, SignInResult::LockedOut);
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
	let users = sign_in.identity_manager();
	let stored = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert!(users.is_locked_out(&stored));
	assert_eq!((stored.lockout_end, stored.access_failed_count), (None, 0));
	let end = stored.auto_lockout_end.unwrap();
	assert!((before + 300..=now() + 300).contains(&end), "{end}");
}

#[tokio::test]
async fn success_clears_the_failure_count() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..4 {
		attempt(&sign_in, "wrong").await;
	}
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
	let users = sign_in.identity_manager();
	assert_eq!(
		users
			.find_by_id(&alice.id)
			.await
			.unwrap()
			.unwrap()
			.access_failed_count,
		0
	);
	assert_eq!(
		attempt(&sign_in, "wrong").await,
		SignInResult::InvalidCredentials
	);
}

#[tokio::test]
async fn an_explicit_lockout_ends_at_its_time() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	users
		.set_lockout_end(&mut alice, Some(now() + 3600))
		.await
		.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
	assert_eq!(
		sign_in.sign_in(&alice, false).await.unwrap(),
		SignInResult::LockedOut
	);
	users
		.set_lockout_end(&mut alice, Some(now() - 1))
		.await
		.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
}

#[tokio::test]
async fn failures_do_not_count_when_the_caller_opts_out() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..6 {
		let result = sign_in
			.password_sign_in("alice", "wrong", false)
			.await
			.unwrap();
		assert_eq!(result, SignInResult::InvalidCredentials);
	}
	let users = sign_in.identity_manager();
	assert_eq!(
		users
			.find_by_id(&alice.id)
			.await
			.unwrap()
			.unwrap()
			.access_failed_count,
		0
	);
}

#[tokio::test]
async fn repeated_failures_do_not_lock_a_user_exempt_from_lockout() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	sign_in
		.identity_manager()
		.set_lockout_enabled(&mut alice, false)
		.await
		.unwrap();
	for _ in 0..6 {
		assert_eq!(
			attempt(&sign_in, "wrong").await,
			SignInResult::InvalidCredentials
		);
	}
	// Otherwise turning lockout on again would lock the user at once.
	let user = stored(&sign_in, &alice).await;
	assert_eq!((user.access_failed_count, user.auto_lockout_end), (0, None));
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
}

#[tokio::test]
async fn failures_do_not_count_when_lockout_is_off() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.enabled = false;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in).await;
	for _ in 0..6 {
		assert_eq!(
			attempt(&sign_in, "wrong").await,
			SignInResult::InvalidCredentials
		);
	}
	let user = stored(&sign_in, &alice).await;
	assert_eq!((user.access_failed_count, user.auto_lockout_end), (0, None));
}

#[tokio::test]
async fn lockout_end_round_trips() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	for end in [None, Some(0), Some(-1), Some(now()), Some(i64::MAX)] {
		let mut user = UserAccount::<String>::create("alice");
		user.lockout_end = end;
		user.auto_lockout_end = end.map(|end| end / 2);
		users.create(&user).await.unwrap();
		assert_eq!(users.find_by_id(&user.id).await.unwrap(), Some(user));
	}
}

async fn stored(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let users = sign_in.identity_manager();
	users.find_by_id(&user.id).await.unwrap().unwrap()
}

#[tokio::test]
async fn new_users_are_locked_after_five_failures_by_default() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	for _ in 0..4 {
		assert_eq!(
			attempt(&sign_in, "wrong").await,
			SignInResult::InvalidCredentials
		);
	}
	assert_eq!(attempt(&sign_in, "wrong").await, SignInResult::LockedOut);
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
}

#[tokio::test]
async fn an_administrator_lockout_needs_no_opt_in() {
	let db = db!(migrated());
	let mut off = IdentityOptions::default();
	off.lockout.enabled = false;
	let (sign_in, lockout_off) = (sign_in(&db.pool), sign_in_with(&db.pool, off));
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	users
		.set_lockout_end(&mut alice, Some(now() + 3600))
		.await
		.unwrap();
	assert_eq!(
		attempt(&lockout_off, PASSWORD).await,
		SignInResult::LockedOut
	);
	users.set_lockout_enabled(&mut alice, false).await.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
}

#[tokio::test]
async fn failures_and_resets_leave_an_administrator_lockout_alone() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	let end = now() + 31_536_000;
	users.set_lockout_end(&mut alice, Some(end)).await.unwrap();
	for _ in 0..6 {
		assert!(users.access_failed(&mut alice).await.unwrap());
		assert_eq!(stored(&sign_in, &alice).await.lockout_end, Some(end));
	}
	users.reset_access_failed_count(&mut alice).await.unwrap();
	assert_eq!(alice.lockout_end, Some(end));
	assert_eq!(stored(&sign_in, &alice).await.lockout_end, Some(end));
	assert_eq!(stored(&sign_in, &alice).await.access_failed_count, 0);
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
}

#[tokio::test]
async fn an_administrator_can_lift_every_lockout() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..5 {
		attempt(&sign_in, "wrong").await;
	}
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
	let mut alice = stored(&sign_in, &alice).await;
	let users = sign_in.identity_manager();
	users.set_lockout_end(&mut alice, None).await.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
}

#[tokio::test]
async fn a_password_alone_does_not_clear_failures_when_two_factor_is_on() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	users
		.set_two_factor_enabled(&mut alice, true)
		.await
		.unwrap();
	for _ in 0..3 {
		attempt(&sign_in, "wrong").await;
	}
	assert_eq!(
		attempt(&sign_in, PASSWORD).await,
		SignInResult::RequiresTwoFactor
	);
	assert_eq!(stored(&sign_in, &alice).await.access_failed_count, 3);
	users.reset_access_failed_count(&mut alice).await.unwrap();
	assert_eq!(stored(&sign_in, &alice).await.access_failed_count, 0);
}

/// Moves the automatic lockout into the past, instead of waiting for it.
async fn expire_automatic_lockout(db: &TestDb) {
	let sql = "UPDATE user_accounts SET auto_lockout_end = 1 WHERE auto_lockout_end IS NOT NULL";
	let result = sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
	assert_eq!(result.rows_affected(), 1);
}

#[tokio::test]
async fn every_attempt_is_available_again_after_an_automatic_lockout() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..2 {
		for _ in 0..4 {
			assert_eq!(
				attempt(&sign_in, "wrong").await,
				SignInResult::InvalidCredentials
			);
		}
		assert_eq!(attempt(&sign_in, "wrong").await, SignInResult::LockedOut);
		expire_automatic_lockout(&db).await;
	}
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
	assert_eq!(stored(&sign_in, &alice).await.auto_lockout_end, None);
}

#[tokio::test]
async fn failures_during_a_lockout_do_not_extend_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	for _ in 0..5 {
		users.access_failed(&mut alice).await.unwrap();
	}
	let end = now() + 60;
	let sql = format!("UPDATE user_accounts SET auto_lockout_end = {end}");
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
		.execute(&db.pool)
		.await
		.unwrap();
	for _ in 0..6 {
		assert!(users.access_failed(&mut alice).await.unwrap());
	}
	let stored = stored(&sign_in, &alice).await;
	assert_eq!(
		(stored.auto_lockout_end, stored.access_failed_count),
		(Some(end), 0)
	);
}

#[tokio::test]
async fn an_automatic_lockout_ends_while_an_administrator_lockout_continues() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	for _ in 0..5 {
		attempt(&sign_in, "wrong").await;
	}
	let mut alice = stored(&sign_in, &alice).await;
	let users = sign_in.identity_manager();
	let end = now() + 3600;
	users.set_lockout_end(&mut alice, Some(end)).await.unwrap();
	assert!(
		stored(&sign_in, &alice).await.auto_lockout_end.is_some(),
		"the two lockouts are separate"
	);
	expire_automatic_lockout(&db).await;
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::LockedOut);
	users
		.set_lockout_end(&mut alice, Some(now() - 1))
		.await
		.unwrap();
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
}

#[tokio::test]
async fn new_users_can_be_left_out_of_lockout() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.allowed_for_new_users = false;
	let sign_in = sign_in_with(&db.pool, options);
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	assert!(!stored(&sign_in, &alice).await.lockout_enabled);
	for _ in 0..6 {
		assert_eq!(
			attempt(&sign_in, "wrong").await,
			SignInResult::InvalidCredentials
		);
	}
	assert_eq!(stored(&sign_in, &alice).await.access_failed_count, 0);
}

#[tokio::test]
async fn the_limit_and_duration_come_from_the_options() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.lockout.max_failed_attempts = 1;
	options.lockout.default_lockout_secs = u64::MAX;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in).await;
	assert_eq!(attempt(&sign_in, "wrong").await, SignInResult::LockedOut);
	let stored = stored(&sign_in, &alice).await;
	assert_eq!(stored.auto_lockout_end, Some(i64::MAX));
}

#[tokio::test]
async fn lockout_changes_only_the_given_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in).await;
	let mut bob = UserAccount::<String>::create("bob");
	users.create(&mut bob, PASSWORD).await.unwrap();
	users.access_failed(&mut bob).await.unwrap();
	let before = stored(&sign_in, &bob).await;
	assert_eq!(before.access_failed_count, 1);
	assert_eq!(bob, before);

	for _ in 0..5 {
		attempt(&sign_in, "wrong").await;
		assert_eq!(stored(&sign_in, &bob).await, before);
	}
	users.reset_access_failed_count(&mut alice).await.unwrap();
	assert_eq!(stored(&sign_in, &bob).await, before);
	assert_eq!(attempt(&sign_in, PASSWORD).await, SignInResult::Success);
	assert_eq!(stored(&sign_in, &bob).await, before);
	for end in [Some(now() + 3600), None] {
		users.set_lockout_end(&mut alice, end).await.unwrap();
		assert_eq!(stored(&sign_in, &bob).await, before);
	}
	users.delete(&alice).await.unwrap();
	for error in [
		users.access_failed(&mut alice).await.unwrap_err(),
		users
			.reset_access_failed_count(&mut alice)
			.await
			.unwrap_err(),
	] {
		assert!(matches!(error, IdentityError::UserNotFound), "{error}");
	}
}

/// Both settings must also apply to an automatic lockout that has already started.
#[tokio::test]
async fn turning_lockout_off_ends_an_automatic_lockout() {
	let db = db!(migrated());
	let strict = sign_in(&db.pool);
	let mut alice = register(&strict).await;
	for _ in 0..5 {
		attempt(&strict, "wrong").await;
	}
	assert_eq!(attempt(&strict, PASSWORD).await, SignInResult::LockedOut);
	let locked = stored(&strict, &alice).await;

	let mut options = IdentityOptions::default();
	options.lockout.enabled = false;
	// With two-factor on, a sign-in leaves the lockout in place for the second half.
	let users = strict.identity_manager();
	users
		.set_two_factor_enabled(&mut alice, true)
		.await
		.unwrap();
	let off = sign_in_with(&db.pool, options);
	assert_eq!(
		attempt(&off, PASSWORD).await,
		SignInResult::RequiresTwoFactor
	);
	assert_eq!(
		stored(&strict, &alice).await.auto_lockout_end,
		locked.auto_lockout_end
	);

	users.set_lockout_enabled(&mut alice, false).await.unwrap();
	assert_eq!(
		attempt(&strict, PASSWORD).await,
		SignInResult::RequiresTwoFactor
	);
}
