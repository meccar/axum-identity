//! RT-A10: a stolen session without the password cannot take the account over. Enrolling an
//! authenticator, changing the address and starting an email change each take the current password, so
//! a thief who holds only a session cannot turn two-factor on to lock the owner out, nor repoint the
//! address at themselves and reset the password. Every backend runs these.

use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecretToken, SessionStart, TIdentityManager,
	UserAccount,
};

use crate::common::{OTHER_PASSWORD, PASSWORD, SignIn, db, migrated, sign_in, sign_in_with};

/// An owner with a password, and a *fresh* session that a thief now holds but whose password the thief
/// does not know. `OTHER_PASSWORD` stands in for every password the thief might try.
async fn owner_and_stolen_session(
	sign_in: &SignIn,
	name: &str,
) -> (UserAccount<String>, SecretToken) {
	let mut owner = UserAccount::<String>::create(name);
	owner.email = Some(format!("{name}@example.com"));
	sign_in
		.identity_manager()
		.create(&mut owner, PASSWORD)
		.await
		.unwrap();
	let user = sign_in
		.authenticate(name, PASSWORD, true)
		.await
		.unwrap()
		.user
		.unwrap();
	let stolen = sign_in
		.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
		.await
		.unwrap();
	(user, stolen)
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn a_stolen_session_without_the_password_cannot_enrol_two_factor() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = super::two_factor::two_factor(&sign_in);
	let (user, stolen) = owner_and_stolen_session(&sign_in, "alice").await;

	// The thief tries to enrol with a password they do not know.
	let attacked = two_factor
		.begin_enrollment(stolen.expose(), OTHER_PASSWORD, None)
		.await;
	assert!(
		matches!(attacked, Err(IdentityError::PasswordMismatch)),
		"{attacked:?}"
	);

	// The owner is not locked out: two-factor is still off, and the owner can still enrol with the
	// right password from the same session.
	let reloaded = sign_in
		.identity_manager()
		.find_by_id(&user.id)
		.await
		.unwrap()
		.unwrap();
	assert!(!reloaded.two_factor_enabled);
	let legitimate = two_factor
		.begin_enrollment(stolen.expose(), PASSWORD, None)
		.await;
	assert!(legitimate.is_ok(), "{legitimate:?}");
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn enrolling_refuses_an_account_without_a_password() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = super::two_factor::two_factor(&sign_in);
	let mut user = UserAccount::<String>::create("external");
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	users.remove_password(&mut user).await.unwrap();
	let stolen = sign_in
		.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
		.await
		.unwrap();
	// No password exists, so none can be proved: enrolment is refused rather than open to a session.
	let refused = two_factor
		.begin_enrollment(stolen.expose(), PASSWORD, None)
		.await;
	assert!(
		matches!(refused, Err(IdentityError::PasswordMismatch)),
		"{refused:?}"
	);
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn five_wrong_passwords_at_enrolment_end_the_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let two_factor = super::two_factor::two_factor(&sign_in);
	let (_user, stolen) = owner_and_stolen_session(&sign_in, "alice").await;
	for _ in 0..5 {
		let wrong = two_factor
			.begin_enrollment(stolen.expose(), OTHER_PASSWORD, None)
			.await;
		assert!(
			matches!(wrong, Err(IdentityError::PasswordMismatch)),
			"{wrong:?}"
		);
	}
	// The session is gone now, so even the right password cannot use it any more, as in confirm_password.
	let after = two_factor
		.begin_enrollment(stolen.expose(), PASSWORD, None)
		.await;
	assert!(
		matches!(after, Err(IdentityError::InvalidToken)),
		"{after:?}"
	);
}

#[tokio::test]
async fn a_stolen_session_without_the_password_cannot_change_the_email() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (user, stolen) = owner_and_stolen_session(&sign_in, "alice").await;

	let attacked = sign_in
		.change_email(stolen.expose(), OTHER_PASSWORD, "thief@evil.example")
		.await;
	assert!(
		matches!(attacked, Err(IdentityError::PasswordMismatch)),
		"{attacked:?}"
	);
	// The address did not move, so a password reset still reaches the owner.
	let reloaded = sign_in
		.identity_manager()
		.find_by_id(&user.id)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(reloaded.email.as_deref(), Some("alice@example.com"));

	// With the real password it works.
	let legitimate = sign_in
		.change_email(stolen.expose(), PASSWORD, "alice.new@example.com")
		.await;
	assert!(legitimate.is_ok(), "{legitimate:?}");
}

#[tokio::test]
async fn a_stolen_session_without_the_password_cannot_start_an_email_change() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let sign_in = sign_in_with(&db.pool, options);
	let mut owner = UserAccount::<String>::create("alice");
	owner.email = Some("alice@example.com".into());
	let users = sign_in.identity_manager();
	users.create(&mut owner, PASSWORD).await.unwrap();
	users.confirm_email_without_proof(&mut owner).await.unwrap();
	let user = sign_in
		.authenticate("alice", PASSWORD, true)
		.await
		.unwrap()
		.user
		.unwrap();
	let stolen = sign_in
		.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
		.await
		.unwrap();

	let attacked = sign_in
		.generate_email_change_token(stolen.expose(), OTHER_PASSWORD, "thief@evil.example")
		.await;
	assert!(
		matches!(attacked, Err(IdentityError::PasswordMismatch)),
		"{attacked:?}"
	);

	let legitimate = sign_in
		.generate_email_change_token(stolen.expose(), PASSWORD, "alice.new@example.com")
		.await;
	assert!(legitimate.is_ok(), "{legitimate:?}");
}
