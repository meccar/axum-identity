//! What a host needs to build a session that ends when the password changes (SEC-5).

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::{
	IdentityError, IdentityOptions, SignInFailure, SignInResult, TIdentityManager, TSignInManager,
	UserAccount,
};

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, Users, db, migrated, set_two_factor, sign_in, sign_in_with,
};

async fn register(sign_in: &SignIn) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

#[tokio::test]
async fn only_an_accepted_sign_in_returns_the_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let users = sign_in.identity_manager();
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(accepted.result, SignInResult::Success);
	assert_eq!(accepted.user, users.find_by_id(&alice.id).await.unwrap());
	let logged = format!("{accepted:?}");
	assert!(logged.contains(&alice.id), "{logged}");
	assert!(!logged.contains(alice.security_stamp.as_deref().unwrap()));
	assert!(!logged.contains("argon2id"), "{logged}");
	for (name, password) in [("alice", "wrong"), ("nobody", PASSWORD)] {
		let refused = sign_in.authenticate(name, password, true).await.unwrap();
		assert_eq!(refused.result, SignInResult::InvalidCredentials);
		assert_eq!(refused.user, None);
	}
	set_two_factor(&db.pool, &mut alice, true).await;
	let half = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(half.result, SignInResult::RequiresTwoFactor);
	assert_eq!(half.user, None);
	assert_eq!(
		half.needs_second_factor,
		users.find_by_id(&alice.id).await.unwrap()
	);
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let locked = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(
		(locked.result, locked.failure, locked.user),
		(
			SignInResult::InvalidCredentials,
			Some(SignInFailure::LockedOut),
			None
		)
	);
}

/// The password changes after the sign-in was accepted, but before the host issues a session.
#[tokio::test]
async fn a_session_from_before_a_password_change_is_invalid() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	let signed_in = accepted.user.unwrap();
	let stamp = signed_in.security_stamp.clone().unwrap();
	let valid = async |stamp: &str| {
		let user = sign_in.validate_security_stamp(&alice.id, stamp).await;
		user.unwrap().is_some()
	};
	assert!(valid(&stamp).await);
	assert!(!valid("").await);
	assert!(!valid(&stamp[1..]).await);
	let mut current = alice.clone();
	let users = sign_in.identity_manager();
	current.concurrency_stamp = signed_in.concurrency_stamp.clone();
	users
		.change_password(&mut current, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(!valid(&stamp).await);
	assert!(valid(current.security_stamp.as_deref().unwrap()).await);
	// Signing in with the copy from before the change is refused too.
	let error = sign_in.sign_in(&signed_in).await.unwrap_err();
	assert!(
		matches!(error, IdentityError::SecurityStampMismatch),
		"{error}"
	);
	alice = current;
	assert_eq!(
		sign_in.sign_in(&alice).await.unwrap(),
		SignInResult::Success
	);
	users.delete(&alice).await.unwrap();
	let error = sign_in.sign_in(&alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::UserNotFound), "{error}");
	let stamp = alice.security_stamp.as_deref().unwrap();
	let gone = sign_in.validate_security_stamp(&alice.id, stamp).await;
	assert_eq!(gone.unwrap(), None);
}

/// Otherwise anyone could sign a user out by guessing wrong passwords.
#[tokio::test]
async fn only_an_administrator_lockout_ends_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	let stamp = alice.security_stamp.clone().unwrap();
	for _ in 0..5 {
		sign_in.authenticate("alice", "wrong", true).await.unwrap();
	}
	assert_eq!(
		sign_in.sign_in(&alice).await.unwrap(),
		SignInResult::LockedOut
	);
	let session = sign_in.validate_security_stamp(&alice.id, &stamp).await;
	assert!(session.unwrap().is_some());
	let users = sign_in.identity_manager();
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let session = sign_in.validate_security_stamp(&alice.id, &stamp).await;
	assert_eq!(session.unwrap(), None);
}

#[tokio::test]
async fn sign_in_without_a_password_applies_the_confirmation_policy() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in).await;
	assert_eq!(
		sign_in.sign_in(&alice).await.unwrap(),
		SignInResult::NotAllowed
	);
}

/// Users written by other software may have no stamps.
#[tokio::test]
async fn a_user_without_stamps_can_sign_in_but_has_no_valid_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in).await;
	alice.security_stamp = None;
	alice.concurrency_stamp = None;
	Users::new(db.pool.clone()).update(&alice).await.unwrap();
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(accepted.result, SignInResult::Success);
	let session = sign_in.validate_security_stamp(&alice.id, "").await;
	assert_eq!(session.unwrap(), None);
	// This is how a host gives an imported user a stamp.
	let mut user = accepted.user.unwrap();
	let users = sign_in.identity_manager();
	users.update_security_stamp(&mut user).await.unwrap();
	let stamp = user.security_stamp.unwrap();
	let session = sign_in.validate_security_stamp(&alice.id, &stamp).await;
	assert!(session.unwrap().is_some());
}

/// `set_lockout_end` renews the stamp as well, but a host may lock a user with SQL.
#[tokio::test]
async fn a_lockout_that_keeps_the_stamp_still_makes_it_invalid() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in).await;
	let stamp = alice.security_stamp.as_deref().unwrap();
	let current = sign_in.validate_security_stamp(&alice.id, stamp).await;
	assert!(current.unwrap().is_some());
	sqlx::raw_sql("UPDATE user_accounts SET lockout_end = 9999999999")
		.execute(&db.pool)
		.await
		.unwrap();
	let locked = sign_in.validate_security_stamp(&alice.id, stamp).await;
	assert!(locked.unwrap().is_none());
}
