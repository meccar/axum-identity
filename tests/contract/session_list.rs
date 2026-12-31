//! Listing and ending one's own sessions, staying signed in, and changing the email address inside
//! a session.

use axum_identity::core::abstractions::session_store::{SessionEmailChange, SessionStore};
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecretToken, SessionAuthenticator, SessionStart,
	TIdentityManager, UserAccount,
};
use tokio::task::JoinSet;

use crate::common::{PASSWORD, SignIn, TestDb, Users, db, migrated, sign_in, sign_in_with};

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

fn password() -> SessionStart {
	SessionStart::new([AuthMethod::Password])
}

async fn start(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let token = sign_in.create_session_with(user, password()).await;
	token.unwrap()
}

async fn is_live(sign_in: &SignIn, token: &SecretToken) -> bool {
	let user = sign_in.find_session_user(token.expose()).await.unwrap();
	user.is_some()
}

async fn run(db: &TestDb, sql: impl Into<String>) {
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
		.execute(&db.pool)
		.await
		.unwrap();
}

async fn ids(sign_in: &SignIn, user: &UserAccount<String>) -> Vec<String> {
	let sessions = sign_in.list_sessions(&user.id).await.unwrap();
	let ids = sessions.iter().map(|session| session.id().unwrap().into());
	ids.collect()
}

#[tokio::test]
async fn a_user_lists_and_ends_only_their_own_sessions() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let first = start(&sign_in, &alice).await;
	run(
		&db,
		"UPDATE security_tokens SET created_at = created_at - 10",
	)
	.await;
	let second = start(&sign_in, &alice).await;
	let bobs = start(&sign_in, &bob).await;
	// Not a session.
	let users = sign_in.identity_manager();
	users.generate_password_reset_token(&alice).await.unwrap();

	let sessions = sign_in.list_sessions(&alice.id).await.unwrap();
	assert_eq!(sessions.len(), 2);
	assert!(sessions[0].started_at() > sessions[1].started_at());
	for session in &sessions {
		assert_eq!(session.methods(), Some(&[AuthMethod::Password][..]));
		assert_eq!(session.last_used_at(), None);
		let text = format!("{session:?}");
		assert!(!text.contains(first.expose()) && !text.contains(second.expose()));
	}
	let bobs_id = ids(&sign_in, &bob).await.remove(0);
	for (user, id) in [
		(&alice, bobs_id.as_str()),
		(&bob, sessions[1].id().unwrap()),
		(&alice, "unknown"),
		(&alice, ""),
		(&alice, &sessions[1].id().unwrap().to_lowercase()),
		(&alice, first.expose()),
	] {
		let ended = sign_in.revoke_session_by_id(&user.id, id).await.unwrap();
		assert!(!ended, "{id}");
	}
	for token in [&first, &second, &bobs] {
		assert!(is_live(&sign_in, token).await);
	}
	let id = sessions[1].id().unwrap();
	assert!(sign_in.revoke_session_by_id(&alice.id, id).await.unwrap());
	assert!(!sign_in.revoke_session_by_id(&alice.id, id).await.unwrap());
	assert!(!is_live(&sign_in, &first).await);
	assert!(is_live(&sign_in, &second).await && is_live(&sign_in, &bobs).await);
	assert_eq!(ids(&sign_in, &alice).await, [sessions[0].id().unwrap()]);
	let nobody = sign_in.list_sessions(&"nobody".to_owned()).await;
	assert_eq!(nobody.unwrap(), []);
}

#[tokio::test]
async fn sessions_that_have_ended_are_not_listed() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 1000;
	let sign_in = sign_in_with(&db.pool, options);
	let mut alice = register(&sign_in, "alice").await;
	let token = start(&sign_in, &alice).await;
	// Used after a while, so the time is written.
	run(
		&db,
		"UPDATE security_tokens SET idle_expires_at = idle_expires_at - 500",
	)
	.await;
	assert!(is_live(&sign_in, &token).await);
	let session = sign_in.list_sessions(&alice.id).await.unwrap().remove(0);
	assert!(session.last_used_at() >= session.started_at());

	for (end, restore) in [
		(
			"UPDATE security_tokens SET expires_at = expires_at - 1000000",
			"UPDATE security_tokens SET expires_at = expires_at + 1000000",
		),
		(
			"UPDATE security_tokens SET idle_expires_at = idle_expires_at - 1000000",
			"UPDATE security_tokens SET idle_expires_at = idle_expires_at + 1000000",
		),
		(
			"UPDATE user_accounts SET lockout_end = 99999999999",
			"UPDATE user_accounts SET lockout_end = NULL",
		),
	] {
		assert_eq!(ids(&sign_in, &alice).await.len(), 1);
		run(&db, end).await;
		assert!(ids(&sign_in, &alice).await.is_empty(), "{end}");
		run(&db, restore).await;
	}
	let users = sign_in.identity_manager();
	users.update_security_stamp(&mut alice).await.unwrap();
	assert_eq!(ids(&sign_in, &alice).await.len(), 0);
}

/// The token changes between looking for the session and deleting it.
#[tokio::test]
async fn a_new_token_does_not_save_a_session_from_being_ended() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	for _ in 0..20 {
		let mut token = start(&sign_in, &alice).await;
		let id = ids(&sign_in, &alice).await.remove(0);
		let renewing = tokio::spawn({
			let sign_in = sign_in.clone();
			async move {
				while let Ok(new) = sign_in.confirm_password(token.expose(), PASSWORD).await {
					token = new;
				}
				token
			}
		});
		tokio::time::sleep(std::time::Duration::from_millis(5)).await;
		assert!(sign_in.revoke_session_by_id(&alice.id, &id).await.unwrap());
		let last = renewing.await.unwrap();
		assert!(!is_live(&sign_in, &last).await);
		assert_eq!(ids(&sign_in, &alice).await.len(), 0);
	}
}

#[tokio::test]
async fn a_persistent_session_lasts_longer_and_has_no_idle_limit() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 60;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in, "alice").await;
	for (persistent, lifetime, idle) in [(false, 8 * 3600, Some(60)), (true, 14 * 24 * 3600, None)]
	{
		let start = password().persistent(persistent);
		sign_in.create_session_with(&alice, start).await.unwrap();
		let times: (i64, Option<i64>) = sqlx::query_as(
			"SELECT expires_at - created_at, idle_expires_at - created_at FROM security_tokens",
		)
		.fetch_one(&db.pool)
		.await
		.unwrap();
		assert_eq!(times, (lifetime, idle));
		sign_in.revoke_sessions(&alice.id).await.unwrap();
	}
}

#[tokio::test]
async fn something_sensitive_needs_a_fresh_proof() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let refused = async |token: &SecretToken, reason: &str| {
		let changed = sign_in.change_email(token.expose(), PASSWORD, "new@example.com");
		for error in [
			changed.await.map(drop),
			sign_in
				.find_recently_authenticated_user(token.expose())
				.await
				.map(drop),
		] {
			assert!(
				matches!(error, Err(IdentityError::ProofRequired)),
				"{reason}: {error:?}"
			);
		}
	};
	let unknown = sign_in.create_session(&alice).await.unwrap();
	refused(&unknown, "unknown").await;
	let token = start(&sign_in, &alice).await;
	let user = sign_in.find_recently_authenticated_user(token.expose());
	assert_eq!(user.await.unwrap().id, alice.id);
	run(
		&db,
		"UPDATE security_tokens SET authenticated_at = authenticated_at - 310",
	)
	.await;
	refused(&token, "too old").await;
	let token = sign_in.confirm_password(token.expose(), PASSWORD).await;
	let token = token.unwrap();
	let token = sign_in
		.change_email(token.expose(), PASSWORD, "new@example.com")
		.await;
	assert!(is_live(&sign_in, &token.unwrap()).await);

	// With two-factor on, a password alone is not enough.
	let users = sign_in.identity_manager();
	alice = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(alice.email.as_deref(), Some("new@example.com"));
	let token = start(&sign_in, &alice).await;
	run(&db, "UPDATE user_accounts SET two_factor_enabled = TRUE").await;
	refused(&token, "without a second factor").await;
	run(&db, "UPDATE security_tokens SET auth_methods = 'pwd mfa'").await;
	let user = sign_in.find_recently_authenticated_user(token.expose());
	assert!(user.await.is_ok());
	let token = sign_in.confirm_password(token.expose(), PASSWORD).await;
	refused(&token.unwrap(), "without the second factor").await;
	let error = sign_in
		.change_email("wrong", PASSWORD, "other@example.com")
		.await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
}

#[tokio::test]
async fn changing_the_email_address_keeps_only_this_session() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	register(&sign_in, "bob").await;
	users.confirm_email_without_proof(&mut alice).await.unwrap();
	let (old, other) = (start(&sign_in, &alice).await, start(&sign_in, &alice).await);
	let reset = users.generate_password_reset_token(&alice).await.unwrap();

	for (email, duplicate) in [
		("BOB@example.com", true),
		("not an address", false),
		("a@b.co\r\nBcc: v", false),
	] {
		let error = sign_in
			.change_email(old.expose(), PASSWORD, email)
			.await
			.unwrap_err();
		assert!(
			match error {
				IdentityError::DuplicateEmail => duplicate,
				IdentityError::InvalidEmail => !duplicate,
				_ => false,
			},
			"{email}: {error}"
		);
		assert!(is_live(&sign_in, &old).await && is_live(&sign_in, &other).await);
	}

	let new = sign_in
		.change_email(old.expose(), PASSWORD, "New@example.com")
		.await;
	let new = new.unwrap();
	assert_ne!(new.expose(), old.expose());
	assert!(is_live(&sign_in, &new).await);
	assert!(!is_live(&sign_in, &old).await && !is_live(&sign_in, &other).await);
	let mut changed = users
		.find_by_email("new@EXAMPLE.com")
		.await
		.unwrap()
		.unwrap();
	assert_eq!(changed.id, alice.id);
	assert_eq!(changed.email.as_deref(), Some("New@example.com"));
	assert!(!changed.email_confirmed);
	assert_ne!(changed.concurrency_stamp, alice.concurrency_stamp);
	assert!(
		users
			.find_by_email("alice@example.com")
			.await
			.unwrap()
			.is_none()
	);
	let result = users.reset_password(&mut changed, reset.expose(), "Another long password");
	assert!(matches!(result.await, Err(IdentityError::InvalidToken)));
	// A copy from before cannot be saved.
	let error = users.set_phone_number(&mut alice, Some("1")).await;
	assert!(matches!(error, Err(IdentityError::ConcurrencyFailure)));
	// The change is no proof of its own.
	assert_eq!(ids(&sign_in, &changed).await.len(), 1);
}

/// Both find the address free, and then the unique index decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_taken_meanwhile_is_reported_as_taken() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..10 {
		let mut tasks = tokio::task::JoinSet::new();
		let mut sessions = Vec::new();
		let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
		for name in ["alice", "bob"] {
			let user = register(&sign_in, &format!("{name}{round}")).await;
			let token = start(&sign_in, &user).await;
			let (sign_in, barrier) = (sign_in.clone(), barrier.clone());
			let session = token.expose().to_owned();
			tasks.spawn(async move {
				barrier.wait().await;
				let email = format!("same{round}@example.com");
				sign_in.change_email(&session, PASSWORD, &email).await
			});
			sessions.push(token);
		}
		let results = tasks.join_all().await;
		let lost: Vec<_> = results.into_iter().filter_map(Result::err).collect();
		assert!(
			matches!(lost[..], [IdentityError::DuplicateEmail]),
			"{lost:?}"
		);
		// The loser keeps the session, the winner has a new token.
		let live = [
			is_live(&sign_in, &sessions[0]).await,
			is_live(&sign_in, &sessions[1]).await,
		];
		assert!(live[0] != live[1], "{live:?}");
	}
}

/// What the store has to refuse by itself, because the manager checked it earlier.
#[tokio::test]
async fn the_store_checks_everything_about_an_email_change() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let store = Users::new(db.pool.clone());
	let token = start(&sign_in, &alice).await;
	let hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	let stamp = alice.security_stamp.clone().unwrap();
	let change = || {
		let mut change = SessionEmailChange::new(&alice.id, 0);
		change.old_security_stamp = &stamp;
		change.old_token_hash = &hash;
		change.new_token_hash = "new";
		change.email = "new@example.com";
		change.normalized_email = "NEW@EXAMPLE.COM";
		change.security_stamp = "s";
		change.concurrency_stamp = "c";
		change
	};
	let mut wrong = [change(), change(), change(), change()];
	wrong[0].user_id = &bob.id;
	wrong[1].old_security_stamp = "x";
	wrong[2].old_token_hash = "x";
	wrong[3].now = i64::MAX;
	for wrong in wrong {
		assert!(!store.change_email_in_session(wrong).await.unwrap());
		assert!(is_live(&sign_in, &token).await);
	}
	run(&db, "UPDATE user_accounts SET lockout_end = 99999999999").await;
	assert!(!store.change_email_in_session(change()).await.unwrap());
	run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;
	// The unique index has the last word, and neither half of the change stays.
	let mut duplicate = change();
	duplicate.normalized_email = "BOB@EXAMPLE.COM";
	assert!(store.change_email_in_session(duplicate).await.is_err());
	assert!(is_live(&sign_in, &token).await);
	assert!(store.change_email_in_session(change()).await.unwrap());
	assert!(!is_live(&sign_in, &token).await);
}

#[tokio::test]
async fn of_parallel_email_changes_exactly_one_wins() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	for round in 0..5 {
		let token = start(&sign_in, &alice).await;
		let mut requests = JoinSet::new();
		// At most MAX_SESSION_ATTEMPTS (5) at once: change_email now checks the password, which counts a
		// session attempt, so more than five in flight would end the session before any could win.
		for i in 0..5 {
			let (sign_in, token) = (sign_in.clone(), token.clone());
			requests.spawn(async move {
				let email = format!("{round}-{i}@example.com");
				sign_in.change_email(token.expose(), PASSWORD, &email).await
			});
		}
		let results = requests.join_all().await;
		let mut won = 0;
		for result in results {
			match result {
				Ok(token) => {
					won += 1;
					assert!(is_live(&sign_in, &token).await);
				}
				Err(error) => assert!(matches!(error, IdentityError::InvalidToken), "{error}"),
			}
		}
		assert_eq!(won, 1);
		let users = sign_in.identity_manager();
		alice = users.find_by_id(&alice.id).await.unwrap().unwrap();
		assert_eq!(ids(&sign_in, &alice).await.len(), 1);
	}
}

/// RT-202: the option promises that whoever is signed in has a confirmed address.
#[tokio::test]
async fn an_unproved_address_does_not_get_around_the_demand_for_a_confirmed_one() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let sign_in = sign_in_with(&db.pool, options);
	let mut mallory = register(&sign_in, "mallory").await;
	let users = sign_in.identity_manager();
	users
		.confirm_email_without_proof(&mut mallory)
		.await
		.unwrap();
	let token = start(&sign_in, &mallory).await;
	let error = sign_in
		.change_email(token.expose(), PASSWORD, "boss@victim.example")
		.await;
	assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
	let user = sign_in.find_session_user(token.expose()).await.unwrap();
	let user = user.unwrap();
	assert!(user.email_confirmed);
	assert_eq!(user.email.as_deref(), Some("mallory@example.com"));
}

/// RT-208: signing out with a token that has just been replaced ends nothing, and says so. The ID
/// of the session still finds it.
#[tokio::test]
async fn signing_out_by_id_also_ends_a_session_with_a_newer_token() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let old = start(&sign_in, &alice).await;
	let principal = sign_in.authenticate_session(old.expose()).await.unwrap();
	let principal = principal.unwrap();
	let new = sign_in.confirm_password(old.expose(), PASSWORD).await;
	let new = new.unwrap();
	assert!(!sign_in.revoke_session(old.expose()).await.unwrap());
	assert!(is_live(&sign_in, &new).await);
	let id = principal.session().unwrap().id().unwrap();
	let ended = sign_in.revoke_session_by_id(principal.id(), id).await;
	assert!(ended.unwrap());
	assert!(!is_live(&sign_in, &new).await);
}
