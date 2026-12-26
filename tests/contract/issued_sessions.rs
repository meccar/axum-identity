//! Sessions issued by the crate: when they start, and everything that ends them.

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::user_account_store::UserAccountStore;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::infra::stores::{SqlUserClaimStore, SqlUserRoleStore};
use axum_identity::{
	IdentityError, IdentityOptions, Role, SessionAuthenticator, SignInResult, TIdentityManager,
	UserAccount, UserClaim, UserRole,
};

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, migrated, sign_in, sign_in_with,
};

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

async fn session(sign_in: &SignIn, user: &UserAccount<String>) -> String {
	let token = sign_in.create_session(user).await.unwrap();
	token.expose().to_owned()
}

/// The ID of the user the token signs in.
async fn owner(sign_in: &SignIn, token: &str) -> Option<String> {
	let user = sign_in.find_session_user(token).await.unwrap();
	user.map(|user| user.id)
}

async fn run(db: &TestDb, sql: &'static str) {
	sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
}

#[tokio::test]
async fn a_session_identifies_only_its_owner() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let accepted = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(accepted.result, SignInResult::Success);
	let token = session(&sign_in, &accepted.user.unwrap()).await;
	let bobs = session(&sign_in, &bob).await;
	assert_ne!(token, bobs);
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id.clone()));
	assert_eq!(owner(&sign_in, &bobs).await, Some(bob.id));
	// Public identifiers and stored values are not credentials (SEC-16).
	let hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	let stamp = alice.security_stamp.unwrap();
	for wrong in ["", "alice", "ALICE", &alice.id, &stamp, &hash, &token[1..]] {
		assert_eq!(owner(&sign_in, wrong).await, None, "{wrong}");
	}
}

#[tokio::test]
async fn an_expired_session_is_invalid() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = session(&sign_in, &alice).await;
	let lifetime: i64 = sqlx::query_scalar("SELECT expires_at - created_at FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	assert_eq!(lifetime, 8 * 3600);
	run(&db, "UPDATE security_tokens SET expires_at = created_at").await;
	assert_eq!(owner(&sign_in, &token).await, None);

	let mut options = IdentityOptions::default();
	options.token.session_lifetime_secs = 0;
	let sign_in = sign_in_with(&db.pool, options);
	let token = session(&sign_in, &alice).await;
	assert_eq!(owner(&sign_in, &token).await, None);
}

#[tokio::test]
async fn signing_out_ends_one_session_or_all() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let bobs = session(&sign_in, &bob).await;
	let first = session(&sign_in, &alice).await;
	let second = session(&sign_in, &alice).await;
	assert!(sign_in.revoke_session(&first).await.unwrap());
	assert!(!sign_in.revoke_session(&first).await.unwrap());
	assert_eq!(owner(&sign_in, &first).await, None);
	assert_eq!(owner(&sign_in, &second).await, Some(alice.id.clone()));

	let third = session(&sign_in, &alice).await;
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	// A reset token is not a session, so signing out with it does nothing.
	assert!(!sign_in.revoke_session(reset.expose()).await.unwrap());
	assert_eq!(sign_in.revoke_sessions(&alice.id).await.unwrap(), 2);
	for token in [&second, &third] {
		assert_eq!(owner(&sign_in, token).await, None);
	}
	assert_eq!(owner(&sign_in, &bobs).await, Some(bob.id));
	users
		.reset_password(&mut alice, reset.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
}

#[tokio::test]
async fn a_token_works_only_for_its_purpose() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let session = session(&sign_in, &alice).await;
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	assert_eq!(owner(&sign_in, reset.expose()).await, None);
	let error = users
		.reset_password(&mut alice, &session, OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidToken), "{error}");
	// Not even if someone relabels the row: the purpose is part of the hash.
	run(&db, "UPDATE security_tokens SET purpose = 'password-reset'").await;
	let error = users
		.reset_password(&mut alice, &session, OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidToken), "{error}");
}

#[tokio::test]
async fn security_changes_end_every_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;

	let token = session(&sign_in, &alice).await;
	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "password change");

	let token = session(&sign_in, &alice).await;
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	users
		.reset_password(&mut alice, reset.expose(), PASSWORD)
		.await
		.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "password reset");

	let token = session(&sign_in, &alice).await;
	users
		.set_email(&mut alice, Some("new@example.com"))
		.await
		.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "email change");

	let token = session(&sign_in, &alice).await;
	users.update_security_stamp(&mut alice).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "security stamp");

	let token = session(&sign_in, &alice).await;
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "administrator lockout");
	// A stolen session must not work again when the lockout is lifted.
	users.set_lockout_end(&mut alice, None).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "lifted lockout");

	let token = session(&sign_in, &alice).await;
	users
		.set_two_factor_enabled(&mut alice, true)
		.await
		.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "two-factor");
	users
		.set_two_factor_enabled(&mut alice, false)
		.await
		.unwrap();
	let token = session(&sign_in, &alice).await;

	// Changes that do not concern who may sign in, or that a stranger can cause, do not.
	users.set_lockout_enabled(&mut alice, true).await.unwrap();
	for _ in 0..5 {
		users.access_failed(&mut alice).await.unwrap();
	}
	assert!(users.is_locked_out(&alice));
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id.clone()));
	// And a user who changes the password meanwhile can stay signed in.
	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(users.is_locked_out(&alice));
	assert_eq!(owner(&sign_in, &token).await, None);
	let token = session(&sign_in, &alice).await;
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id.clone()));

	users.delete(&alice).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "deleted user");
}

#[tokio::test]
async fn a_session_is_not_started_for_a_user_who_may_not_sign_in() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let strict = sign_in_with(&db.pool, options);
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let error = strict.create_session(&alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::NotAllowed), "{error}");

	let stale = alice.clone();
	users.update_security_stamp(&mut alice).await.unwrap();
	let error = sign_in.create_session(&stale).await.unwrap_err();
	assert!(
		matches!(error, IdentityError::SecurityStampMismatch),
		"{error}"
	);

	users
		.set_two_factor_enabled(&mut alice, true)
		.await
		.unwrap();
	let error = sign_in.create_session(&alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::NotAllowed), "{error}");
	let token = sign_in
		.create_session_after_two_factor(&alice)
		.await
		.unwrap();
	assert_eq!(
		owner(&sign_in, token.expose()).await,
		Some(alice.id.clone())
	);
	let error = strict
		.create_session_after_two_factor(&alice)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::NotAllowed), "{error}");

	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let error = sign_in
		.create_session_after_two_factor(&alice)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::LockedOut), "{error}");
	let error = sign_in.create_session(&alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::LockedOut), "{error}");
}

#[tokio::test]
async fn the_principal_holds_the_current_roles_and_claims_of_that_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let roles = SqlRoleStore::<_, String>::new(db.pool.clone());
	let members = SqlUserRoleStore::<_, String>::new(db.pool.clone());
	let claims = SqlUserClaimStore::<_, String>::new(db.pool.clone());
	let (admin, editor) = (Role::<String>::create("admin"), Role::create("editor"));
	roles.create(&admin).await.unwrap();
	roles.create(&editor).await.unwrap();
	let alice_is_editor = UserRole::create(alice.id.clone(), editor.id.clone());
	members.create(&alice_is_editor).await.unwrap();
	let bob_is_admin = UserRole::create(bob.id.clone(), admin.id.clone());
	members.create(&bob_is_admin).await.unwrap();
	for (user, department) in [(&alice, "it"), (&bob, "hr")] {
		let mut claim = UserClaim::create(user.id.clone());
		claim.claim_type = Some("department".into());
		claim.claim_value = Some(department.into());
		claims.create(&claim).await.unwrap();
	}

	let token = session(&sign_in, &alice).await;
	let user = sign_in.authenticate_session(&token).await.unwrap().unwrap();
	assert_eq!(user.id(), &alice.id);
	assert_eq!(user.user_name(), Some("alice"));
	assert_eq!(user.roles(), ["editor"]);
	assert_eq!(user.claims(), [("department".into(), "it".into())]);

	// A role without a name grants nothing, and does not get in the way.
	let mut unnamed = Role::<String>::create("x");
	unnamed.name = None;
	roles.create(&unnamed).await.unwrap();
	let alice_is_unnamed = UserRole::create(alice.id.clone(), unnamed.id.clone());
	members.create(&alice_is_unnamed).await.unwrap();
	let user = sign_in.authenticate_session(&token).await.unwrap().unwrap();
	assert_eq!(user.roles(), ["editor"]);

	// Taking a role away applies to sessions that already exist.
	roles.delete(&editor.id).await.unwrap();
	let user = sign_in.authenticate_session(&token).await.unwrap().unwrap();
	assert!(!user.has_role("editor"));
	assert_eq!(sign_in.authenticate_session("alice").await.unwrap(), None);
}

/// If the roles or the session cannot be read, the user must not count as signed in.
#[tokio::test]
async fn a_database_failure_is_an_error_not_a_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = session(&sign_in, &alice).await;
	for (hide, show) in [
		(
			"ALTER TABLE user_claims RENAME TO hidden_claims",
			"ALTER TABLE hidden_claims RENAME TO user_claims",
		),
		(
			"ALTER TABLE user_roles RENAME TO hidden_roles",
			"ALTER TABLE hidden_roles RENAME TO user_roles",
		),
		(
			"ALTER TABLE security_tokens RENAME TO hidden",
			"ALTER TABLE hidden RENAME TO security_tokens",
		),
	] {
		run(&db, hide).await;
		let error = sign_in.authenticate_session(&token).await.unwrap_err();
		assert!(matches!(error, IdentityError::Store(_)), "{error}");
		run(&db, show).await;
	}
	// The last table hidden was the one with the tokens.
	run(&db, "ALTER TABLE security_tokens RENAME TO hidden").await;
	assert!(sign_in.create_session(&alice).await.is_err());
	assert!(sign_in.revoke_session(&token).await.is_err());
	run(&db, "ALTER TABLE hidden RENAME TO security_tokens").await;
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id));
}

/// Loading a user, changing it and saving it must not go around the rules of the setters.
#[tokio::test]
async fn saving_new_credentials_with_update_ends_sessions_and_resets() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	users
		.set_email(&mut alice, Some("old@example.com"))
		.await
		.unwrap();
	users.confirm_email_without_proof(&mut alice).await.unwrap();

	let token = session(&sign_in, &alice).await;
	users.update(&mut alice).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id.clone()));
	assert!(alice.email_confirmed);
	let changes: [fn(&mut UserAccount<String>); 4] = [
		|user| user.phone_number = Some("555-0100".into()),
		|user| user.phone_number = None,
		|user| user.user_name = Some("alice2".into()),
		|user| user.user_name = Some("alice".into()),
	];
	for change in changes {
		let token = session(&sign_in, &alice).await;
		change(&mut alice);
		users.update(&mut alice).await.unwrap();
		assert_eq!(owner(&sign_in, &token).await, None);
	}

	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	let before = alice.clone();
	alice.email = Some("new@example.com\r\nBcc: x@example.com".into());
	let error = users.update(&mut alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidEmail), "{error}");
	alice = before;
	alice.email = Some("new@example.com".into());
	users.update(&mut alice).await.unwrap();
	assert!(!alice.email_confirmed);
	assert_eq!(owner(&sign_in, &token).await, None, "email");
	let error = users
		.reset_password(&mut alice, reset.expose(), OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidToken), "{error}");

	let token = session(&sign_in, &alice).await;
	alice.email = None;
	users.update(&mut alice).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, None, "removed email");
	let found = users.find_by_email("new@example.com").await.unwrap();
	assert_eq!(found, None);

	// The hash is not for the caller to set.
	let before = alice.clone();
	alice.password_hash = Some(users.hash_password_async(OTHER_PASSWORD).await.unwrap());
	let error = users.update(&mut alice).await.unwrap_err();
	assert!(
		matches!(error, IdentityError::ConcurrencyFailure),
		"{error}"
	);
	alice = before;

	alice.user_name = Some("bad name!".into());
	let error = users.update(&mut alice).await.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidUserName), "{error}");
	alice.user_name = None;
	users.update(&mut alice).await.unwrap();
	assert_eq!(users.find_by_name("alice").await.unwrap(), None);
	assert_eq!(users.find_by_id(&alice.id).await.unwrap(), Some(alice));
}

/// Each condition on a token has to hold by itself, whatever else is in the row.
#[tokio::test]
async fn the_owner_purpose_and_lockout_are_each_checked() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	register(&sign_in, "alice").await;
	register(&sign_in, "bob").await;
	// Users imported with the same stamp.
	run(&db, "UPDATE user_accounts SET security_stamp = 'same'").await;
	let mut tokens = Vec::new();
	for name in ["alice", "bob"] {
		let user = users.find_by_name(name).await.unwrap().unwrap();
		tokens.push((session(&sign_in, &user).await, user));
	}
	for (token, user) in &tokens {
		assert_eq!(owner(&sign_in, token).await.as_ref(), Some(&user.id));
	}

	run(&db, "UPDATE security_tokens SET purpose = 'password-reset'").await;
	for (token, _) in &tokens {
		assert_eq!(owner(&sign_in, token).await, None);
	}
	run(&db, "UPDATE security_tokens SET purpose = 'session'").await;

	// A lockout written by something that does not renew the stamp.
	run(
		&db,
		"UPDATE user_accounts SET lockout_end = 9999999999 WHERE user_name = 'alice'",
	)
	.await;
	assert_eq!(owner(&sign_in, &tokens[0].0).await, None);
	assert!(owner(&sign_in, &tokens[1].0).await.is_some());
}

/// A sign-in elsewhere can replace an outdated hash between loading and saving a user. Saving must
/// neither bring the old hash back nor sign the user out.
#[tokio::test]
async fn a_hash_upgrade_in_between_does_not_end_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let token = session(&sign_in, &alice).await;
	let store = Users::new(db.pool.clone());
	assert!(store.upgrade_password_hash(&alice, "newer").await.unwrap());
	for change in 0..2 {
		let mut copy = alice.clone();
		let error = match change {
			0 => users.set_lockout_enabled(&mut copy, true).await,
			_ => users.set_email(&mut copy, Some("a@example.com")).await,
		};
		assert!(
			matches!(error, Err(IdentityError::ConcurrencyFailure)),
			"{error:?}"
		);
	}
	alice = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(alice.password_hash.as_deref(), Some("newer"));
	users.set_lockout_enabled(&mut alice, true).await.unwrap();
	assert_eq!(owner(&sign_in, &token).await, Some(alice.id));
}
