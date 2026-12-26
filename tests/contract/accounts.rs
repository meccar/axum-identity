//! `IdentityManager` and `SignInManager` behaviour. Results are read back from the database.

use axum_identity::core::abstractions::PasswordHasher;
use axum_identity::{
	IdentityError, IdentityManager, IdentityOptions, SignInResult, TIdentityManager,
	TSignInManager, UserAccount,
};

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, migrated, outdated_hasher,
	set_two_factor, sign_in, sign_in_with,
};

type Manager = IdentityManager<String, Users, FastHasher>;

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	sign_in
		.identity_manager()
		.create(&mut user, PASSWORD)
		.await
		.unwrap();
	user
}

async fn reload(users: &Manager, user: &UserAccount<String>) -> UserAccount<String> {
	users
		.find_by_id(&user.id)
		.await
		.unwrap()
		.expect("user exists")
}

async fn attempt(sign_in: &SignIn, name: &str, password: &str) -> SignInResult {
	sign_in
		.password_sign_in(name, password, true)
		.await
		.unwrap()
}

#[tokio::test]
async fn create_stores_a_hashed_and_normalized_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let alice = register(&sign_in, "Alice").await;
	let stored = reload(users, &alice).await;
	assert_eq!(stored, alice);
	assert_eq!(stored.normalized_user_name.as_deref(), Some("ALICE"));
	assert_eq!(
		stored.normalized_email.as_deref(),
		Some("ALICE@EXAMPLE.COM")
	);
	assert!(stored.password_hash.unwrap().starts_with("$argon2id$"));
	assert!(stored.security_stamp.is_some() && !stored.email_confirmed);
	assert_eq!(
		users.find_by_name(" aLICE ").await.unwrap(),
		Some(alice.clone())
	);
	assert_eq!(
		users.find_by_email("alice@EXAMPLE.com").await.unwrap(),
		Some(alice)
	);
}

#[tokio::test]
async fn create_rejects_bad_input_without_storing_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	register(&sign_in, "alice").await;
	let create = async |name: &str, email: &str, password: &str| {
		let mut user = UserAccount::<String>::create(name);
		user.email = Some(email.into());
		let error = users.create(&mut user, password).await.unwrap_err();
		assert_eq!(users.find_by_id(&user.id).await.unwrap(), None);
		error
	};
	let error = create("ALICE", "new@example.com", PASSWORD).await;
	assert!(matches!(error, IdentityError::DuplicateUserName), "{error}");
	let error = create("bob", "ALICE@example.com", PASSWORD).await;
	assert!(matches!(error, IdentityError::DuplicateEmail), "{error}");
	let error = create("bad name", "new@example.com", PASSWORD).await;
	assert!(matches!(error, IdentityError::InvalidUserName), "{error}");
	let error = create("bob", "not-an-email", PASSWORD).await;
	assert!(matches!(error, IdentityError::InvalidEmail), "{error}");
	let error = create("bob", "new@example.com", "weak").await;
	assert!(
		matches!(error, IdentityError::PasswordValidation(_)),
		"{error}"
	);
}

#[tokio::test]
async fn password_sign_in_checks_the_password() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	assert_eq!(
		attempt(&sign_in, "ALICE", PASSWORD).await,
		SignInResult::Success
	);
	for (name, password) in [
		("alice", OTHER_PASSWORD),
		("alice", ""),
		("nobody", PASSWORD),
	] {
		let result = attempt(&sign_in, name, password).await;
		assert_eq!(
			result,
			SignInResult::InvalidCredentials,
			"{name} {password}"
		);
	}
	sign_in
		.identity_manager()
		.remove_password(&mut alice)
		.await
		.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::InvalidCredentials
	);
}

#[tokio::test]
async fn confirmation_and_two_factor_change_the_verdict() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	options.sign_in.require_confirmed_phone_number = true;
	let sign_in = sign_in_with(&db.pool, options);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::NotAllowed
	);
	users.confirm_email_without_proof(&mut alice).await.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::NotAllowed
	);
	users
		.set_phone_number(&mut alice, Some("555-0100"))
		.await
		.unwrap();
	users
		.confirm_phone_number_without_proof(&mut alice)
		.await
		.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::Success
	);
	assert_eq!(
		sign_in.sign_in(&alice, false).await.unwrap(),
		SignInResult::Success
	);
	set_two_factor(&db.pool, &mut alice, true).await;
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::RequiresTwoFactor
	);
	assert_eq!(
		sign_in.sign_in(&alice, false).await.unwrap(),
		SignInResult::RequiresTwoFactor
	);
	users
		.set_email(&mut alice, Some("new@example.com"))
		.await
		.unwrap();
	assert!(!reload(users, &alice).await.email_confirmed);
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::NotAllowed
	);
}

#[tokio::test]
async fn changing_the_password_needs_the_current_one() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let before = alice.clone();
	let error = users
		.change_password(&mut alice, "wrong", OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::PasswordMismatch), "{error}");
	assert_eq!(reload(users, &alice).await, before);
	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::InvalidCredentials
	);
	assert_eq!(
		attempt(&sign_in, "alice", OTHER_PASSWORD).await,
		SignInResult::Success
	);
	assert_ne!(
		reload(users, &alice).await.security_stamp,
		before.security_stamp
	);
}

#[tokio::test]
async fn passwords_can_be_removed_and_added_once() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	assert!(
		users
			.add_password(&mut alice, OTHER_PASSWORD)
			.await
			.is_err()
	);
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::Success
	);
	let mut alice = reload(users, &alice).await;
	users.remove_password(&mut alice).await.unwrap();
	assert!(!users.has_password(&reload(users, &alice).await));
	users
		.add_password(&mut alice, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", OTHER_PASSWORD).await,
		SignInResult::Success
	);
}

#[tokio::test]
async fn names_and_emails_stay_unique_when_changed() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let error = users
		.set_user_name(&mut alice, Some("BOB"))
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::DuplicateUserName), "{error}");
	let error = users
		.set_email(&mut alice, Some("BOB@example.com"))
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::DuplicateEmail), "{error}");
	users
		.set_user_name(&mut alice, Some("Alicia"))
		.await
		.unwrap();
	users
		.set_email(&mut alice, Some("alicia@example.com"))
		.await
		.unwrap();
	assert_eq!(
		users.find_by_name("alicia").await.unwrap(),
		Some(alice.clone())
	);
	assert_eq!(
		users.find_by_email("ALICIA@example.com").await.unwrap(),
		Some(alice)
	);
	assert_eq!(users.find_by_name("alice").await.unwrap(), None);
	assert_eq!(users.find_by_name("bob").await.unwrap(), Some(bob));
}

#[tokio::test]
async fn sign_in_upgrades_an_outdated_hash() {
	let db: TestDb = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let old = outdated_hasher().hash_password(PASSWORD).unwrap();
	alice.password_hash = Some(old.clone());
	alice.security_stamp = Some("imported".into());
	users.update(&mut alice).await.unwrap();
	assert_eq!(
		attempt(&sign_in, "alice", OTHER_PASSWORD).await,
		SignInResult::InvalidCredentials
	);
	assert_eq!(
		reload(users, &alice).await.password_hash.as_ref(),
		Some(&old)
	);
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(accepted.result, SignInResult::Success);
	assert_eq!(accepted.user, Some(reload(users, &alice).await));
	let upgraded = reload(users, &alice).await.password_hash.unwrap();
	assert!(upgraded.contains("m=16,"), "{upgraded}");
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::Success
	);
}

/// Otherwise the old hash would stay for good.
#[tokio::test]
async fn an_outdated_hash_is_upgraded_even_if_the_policy_is_stricter_now() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let hash = outdated_hasher().hash_password("weak");
	alice.password_hash = Some(hash.unwrap());
	alice.security_stamp = Some("imported".into());
	users.update(&mut alice).await.unwrap();
	for _ in 0..2 {
		assert_eq!(
			attempt(&sign_in, "alice", "weak").await,
			SignInResult::Success
		);
		let upgraded = reload(users, &alice).await.password_hash.unwrap();
		assert!(upgraded.contains("m=16,"), "{upgraded}");
	}
	// The policy still applies to a new password.
	let error = users.set_password(&mut alice, "weak").await.unwrap_err();
	assert!(
		matches!(error, IdentityError::PasswordValidation(_)),
		"{error}"
	);
}

#[tokio::test]
async fn deleted_users_cannot_sign_in() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	register(&sign_in, "bob").await;
	assert!(sign_in.identity_manager().delete(&alice).await.unwrap());
	assert_eq!(
		attempt(&sign_in, "alice", PASSWORD).await,
		SignInResult::InvalidCredentials
	);
	assert_eq!(
		attempt(&sign_in, "bob", PASSWORD).await,
		SignInResult::Success
	);
}

#[tokio::test]
async fn sensitive_changes_renew_the_right_stamps() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let first = reload(users, &alice).await;
	users.update(&mut alice).await.unwrap();
	let updated = reload(users, &alice).await;
	assert!(updated.concurrency_stamp.is_some());
	assert_ne!(updated.concurrency_stamp, first.concurrency_stamp);
	users.remove_password(&mut alice).await.unwrap();
	let removed = reload(users, &alice).await;
	assert!(removed.security_stamp.is_some());
	assert_ne!(removed.security_stamp, updated.security_stamp);
}

#[tokio::test]
async fn a_new_phone_number_is_unconfirmed() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	users
		.set_phone_number(&mut alice, Some("555-0100"))
		.await
		.unwrap();
	users
		.confirm_phone_number_without_proof(&mut alice)
		.await
		.unwrap();
	assert!(reload(users, &alice).await.phone_number_confirmed);
	users
		.set_phone_number(&mut alice, Some("555-0199"))
		.await
		.unwrap();
	let stored = reload(users, &alice).await;
	assert_eq!(stored.phone_number.as_deref(), Some("555-0199"));
	assert!(!stored.phone_number_confirmed);
}

/// Only `TwoFactorManager` may, after checking a code.
#[tokio::test]
async fn nobody_can_switch_two_factor_by_saving_a_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	alice.two_factor_enabled = true;
	let error = users.create(&mut alice, PASSWORD).await;
	assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
	alice.two_factor_enabled = false;
	users.create(&mut alice, PASSWORD).await.unwrap();
	for on in [true, false] {
		alice.two_factor_enabled = on;
		let error = users.update(&mut alice).await;
		assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
		assert_eq!(reload(users, &alice).await.two_factor_enabled, !on);
		alice.two_factor_enabled = !on;
		set_two_factor(&db.pool, &mut alice, on).await;
	}
}

#[tokio::test]
async fn an_administrator_can_turn_two_factor_off() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let old = sign_in.create_session(&alice).await.unwrap();
	let stale = alice.clone();
	sqlx::raw_sql("UPDATE user_accounts SET two_factor_enabled = TRUE")
		.execute(&db.pool)
		.await
		.unwrap();
	alice.two_factor_enabled = true;
	// Also while the user is locked, and without lifting that.
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let error = users
		.disable_two_factor_without_proof(&mut stale.clone())
		.await;
	assert!(
		matches!(error, Err(IdentityError::SecurityStampMismatch)),
		"{error:?}"
	);
	users
		.disable_two_factor_without_proof(&mut alice)
		.await
		.unwrap();
	let stored = reload(users, &alice).await;
	assert!(!stored.two_factor_enabled);
	assert_eq!(stored.lockout_end, Some(i64::MAX));
	assert_eq!(stored.security_stamp, alice.security_stamp);
	users.set_lockout_end(&mut alice, None).await.unwrap();
	let user = sign_in.find_session_user(old.expose()).await.unwrap();
	assert_eq!(user, None);
	sign_in.create_session(&alice).await.unwrap();
	users.delete(&alice).await.unwrap();
	let error = users.disable_two_factor_without_proof(&mut alice).await;
	assert!(
		matches!(error, Err(IdentityError::UserNotFound)),
		"{error:?}"
	);
}

/// A caller who is told that a change failed must not store it with the next one (IMP-3).
#[tokio::test]
async fn a_change_that_fails_leaves_the_callers_copy_alone() {
	let db = db!(migrated());
	let working = sign_in(&db.second_pool().await);
	let working = working.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	alice.phone_number = Some("555-0100".into());
	working.create(&mut alice, PASSWORD).await.unwrap();
	let before = alice.clone();

	let broken = sign_in(&db.pool);
	let broken = broken.identity_manager();
	db.pool.close().await;
	let user = &mut alice;
	for result in [
		broken.set_password(user, OTHER_PASSWORD).await,
		broken.remove_password(user).await,
		broken.set_user_name(user, None).await,
		broken.set_email(user, None).await,
		broken.set_phone_number(user, None).await,
		broken.update_security_stamp(user).await,
		broken.set_lockout_enabled(user, false).await,
		broken.confirm_email_without_proof(user).await,
	] {
		assert!(matches!(result, Err(IdentityError::Store(_))), "{result:?}");
	}
	assert_eq!(alice, before);

	working.set_lockout_enabled(&mut alice, true).await.unwrap();
	let stored = working.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(stored.password_hash, before.password_hash);
	assert_eq!(stored.security_stamp, before.security_stamp);

	// The same when the database answers, but refuses.
	let mut bob = UserAccount::<String>::create("bob");
	working.create(&mut bob, PASSWORD).await.unwrap();
	let before = bob.clone();
	bob.email = Some("alice@example.com".into());
	let edited = bob.clone();
	let error = working.update(&mut bob).await.unwrap_err();
	assert!(matches!(error, IdentityError::DuplicateEmail), "{error:?}");
	assert_eq!(bob, edited);
	let mut outdated = before.clone();
	working.update_security_stamp(&mut outdated).await.unwrap();
	let mut outdated = before.clone();
	let error = working.set_password(&mut outdated, OTHER_PASSWORD).await;
	assert!(matches!(error, Err(IdentityError::ConcurrencyFailure)));
	assert_eq!(outdated, before);
}
