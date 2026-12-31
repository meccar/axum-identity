//! Changing the email address only once the new one is confirmed (RT-202).

use std::time::Duration;

use axum_identity::core::abstractions::security_token_store::SecurityTokenStore;
use axum_identity::core::abstractions::session_store::{SessionEmailChange, SessionStore};
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecretToken, SessionAuthenticator, SessionStart,
	SignInResult, TIdentityManager, TokenPurpose, UserAccount,
};
use tokio::task::JoinSet;

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, migrated, sign_in, sign_in_with,
};

const NEW: &str = "New@example.com";

/// A registered user whose address is confirmed.
async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	users.confirm_email_without_proof(&mut user).await.unwrap();
	user
}

async fn start(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let start = SessionStart::new([AuthMethod::Password]);
	sign_in.create_session_with(user, start).await.unwrap()
}

async fn is_live(sign_in: &SignIn, token: &SecretToken) -> bool {
	let user = sign_in.find_session_user(token.expose()).await.unwrap();
	user.is_some()
}

async fn reload(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let user = sign_in.identity_manager().find_by_id(&user.id).await;
	user.unwrap().unwrap()
}

async fn ask(sign_in: &SignIn, session: &SecretToken, email: &str) -> SecretToken {
	let token = sign_in
		.generate_email_change_token(session.expose(), PASSWORD, email)
		.await;
	token.unwrap()
}

type Changed = Result<SecretToken, IdentityError<sqlx::Error>>;

async fn confirm(
	sign_in: &SignIn,
	session: &SecretToken,
	email: &str,
	token: &SecretToken,
) -> Changed {
	sign_in
		.confirm_email_change(session.expose(), email, token.expose())
		.await
}

async fn run(db: &TestDb, sql: impl Into<String>) {
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
		.execute(&db.pool)
		.await
		.unwrap();
}

macro_rules! assert_error {
	($result:expr, $error:pat) => {
		let result = $result;
		assert!(matches!(result, Err($error)), "{result:?}");
	};
}

#[tokio::test]
async fn an_address_replaces_the_old_one_only_once_it_is_confirmed() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.sign_in.require_confirmed_email = true;
	let sign_in = sign_in_with(&db.pool, options);
	let users = sign_in.identity_manager();
	let alice = register(&sign_in, "alice").await;
	let (session, other) = (start(&sign_in, &alice).await, start(&sign_in, &alice).await);
	let first = ask(&sign_in, &session, NEW).await;
	let second = ask(&sign_in, &session, NEW).await;
	// Nothing has changed, so the old address is still the one that gets a reset.
	assert_eq!(reload(&sign_in, &alice).await, alice);
	assert!(users.find_by_email(NEW).await.unwrap().is_none());
	assert!(is_live(&sign_in, &session).await && is_live(&sign_in, &other).await);
	let reset = users.generate_password_reset_token(&alice).await.unwrap();

	let kept = confirm(&sign_in, &session, NEW, &first).await.unwrap();
	let mut changed = reload(&sign_in, &alice).await;
	assert_eq!(changed.email.as_deref(), Some(NEW));
	assert!(changed.email_confirmed);
	assert_ne!(changed.security_stamp, alice.security_stamp);
	assert_ne!(changed.concurrency_stamp, alice.concurrency_stamp);
	assert_eq!(
		users.find_by_email("new@EXAMPLE.com").await.unwrap(),
		Some(changed.clone())
	);
	let principal = sign_in.authenticate_session(kept.expose()).await.unwrap();
	let principal = principal.unwrap();
	assert_eq!(principal.email(), Some(NEW));
	assert!(principal.email_confirmed() && !principal.two_factor_enabled());
	assert!(!is_live(&sign_in, &session).await && !is_live(&sign_in, &other).await);
	// Neither token works any more, and nor does the reset for the old address.
	for used in [&first, &second] {
		assert_error!(
			confirm(&sign_in, &kept, NEW, used).await,
			IdentityError::InvalidToken
		);
	}
	let result = users.reset_password(&mut changed, reset.expose(), OTHER_PASSWORD);
	assert_error!(result.await, IdentityError::InvalidToken);
	let attempt = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
}

#[tokio::test]
async fn asking_for_another_address_takes_a_fresh_proof() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let ask = async |email: &str| {
		sign_in
			.generate_email_change_token(session.expose(), PASSWORD, email)
			.await
	};
	assert_error!(ask("no address").await, IdentityError::InvalidEmail);
	assert_error!(ask("a@b.co\r\nBcc: v").await, IdentityError::InvalidEmail);
	for wrong in ["", "unknown"] {
		let result = sign_in
			.generate_email_change_token(wrong, PASSWORD, NEW)
			.await;
		assert_error!(result, IdentityError::InvalidToken);
	}
	run(&db, "UPDATE user_accounts SET two_factor_enabled = TRUE").await;
	assert_error!(ask(NEW).await, IdentityError::ProofRequired);
	run(&db, "UPDATE security_tokens SET auth_methods = 'pwd mfa'").await;
	assert!(ask(NEW).await.is_ok());
	run(&db, "UPDATE security_tokens SET authenticated_at = 0").await;
	assert_error!(ask(NEW).await, IdentityError::ProofRequired);
}

#[tokio::test]
async fn a_token_is_good_for_one_user_one_address_and_one_purpose() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let (session, bobs) = (start(&sign_in, &alice).await, start(&sign_in, &bob).await);
	let token = ask(&sign_in, &session, NEW).await;
	let old = alice.email.as_deref().unwrap();
	let confirmation = users
		.generate_email_confirmation_token(&alice)
		.await
		.unwrap();
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	for (session, email, token) in [
		(&bobs, NEW, &token),
		(&session, "other@example.com", &token),
		(&session, "new@example.com", &token),
		(&session, " New@example.com", &token),
		(&session, "\u{ff2e}ew@example.com", &token),
		(&session, "New@example.com\0", &token),
		(&session, "", &token),
		// Whether someone has the address is not for whoever only guesses.
		(&session, "bob@example.com", &token),
		(&session, old, &confirmation),
		(&session, NEW, &confirmation),
		(&session, NEW, &reset),
		(&session, NEW, &session),
		(&token, NEW, &token),
	] {
		let result = confirm(&sign_in, session, email, token).await;
		assert_error!(result, IdentityError::InvalidToken);
	}
	// Nor is it good for anything else.
	let mut copy = alice.clone();
	let result = users.confirm_email(&mut copy, token.expose()).await;
	assert_error!(result, IdentityError::InvalidToken);
	let result = users.reset_password(&mut copy, token.expose(), OTHER_PASSWORD);
	assert_error!(result.await, IdentityError::InvalidToken);
	assert!(!is_live(&sign_in, &token).await);

	for user in [&alice, &bob] {
		assert_eq!(&reload(&sign_in, user).await, user);
	}
	assert!(confirm(&sign_in, &session, NEW, &token).await.is_ok());
}

#[tokio::test]
async fn a_pending_change_ends_with_time_and_with_every_change_of_the_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	for how in [
		"time",
		"password",
		"lockout",
		"lifted",
		"everywhere",
		"other",
	] {
		let mut user = register(&sign_in, how).await;
		let session = start(&sign_in, &user).await;
		let email = format!("new-{how}@example.com");
		let token = ask(&sign_in, &session, &email).await;
		let mut current = session;
		match how {
			"time" => {
				let sql =
					"UPDATE security_tokens SET expires_at = 1 WHERE purpose = 'email-change'";
				run(&db, sql).await;
			}
			"password" => {
				current = sign_in
					.change_password(current.expose(), PASSWORD, OTHER_PASSWORD)
					.await
					.unwrap();
			}
			"lockout" => users
				.set_lockout_end(&mut user, Some(i64::MAX))
				.await
				.unwrap(),
			"lifted" => {
				users
					.set_lockout_end(&mut user, Some(i64::MAX))
					.await
					.unwrap();
				users.set_lockout_end(&mut user, None).await.unwrap();
				current = start(&sign_in, &reload(&sign_in, &user).await).await;
			}
			"everywhere" => {
				sign_in.revoke_sessions(&user.id).await.unwrap();
				current = start(&sign_in, &user).await;
			}
			_ => {
				users
					.set_phone_number(&mut user, Some("555"))
					.await
					.unwrap();
				current = start(&sign_in, &user).await;
			}
		}
		let result = confirm(&sign_in, &current, &email, &token).await;
		assert!(
			matches!(result, Err(IdentityError::InvalidToken)),
			"{how}: {result:?}"
		);
		let user = reload(&sign_in, &user).await;
		assert_eq!(user.email, Some(format!("{how}@example.com")), "{how}");
	}
}

/// The mail may be opened on another device, while the first session goes on.
#[tokio::test]
async fn any_session_of_the_user_can_confirm_without_another_proof() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let token = ask(&sign_in, &session, NEW).await;
	// The same session, with another token.
	let session = sign_in.confirm_password(session.expose(), PASSWORD).await;
	let session = session.unwrap();
	let phone = start(&sign_in, &alice).await;
	run(&db, "UPDATE security_tokens SET authenticated_at = 0").await;
	let phone = confirm(&sign_in, &phone, NEW, &token).await.unwrap();
	assert!(!is_live(&sign_in, &session).await);
	// The confirmation is no proof of its own.
	assert_error!(
		sign_in
			.find_recently_authenticated_user(phone.expose())
			.await,
		IdentityError::ProofRequired
	);
}

async fn id_of(sign_in: &SignIn, session: &SecretToken) -> String {
	let user = sign_in.authenticate_session(session.expose()).await;
	let user = user.unwrap().unwrap();
	user.session().unwrap().id().unwrap().to_owned()
}

/// RT-602: someone has stolen a session and asked for a change to an address of their own. Once that
/// session is over, the change must not be finished in another one.
#[tokio::test]
async fn a_pending_change_ends_with_the_session_in_which_it_was_asked_for() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for how in ["by-id", "sign-out", "everywhere", "expiry", "idle"] {
		let user = register(&sign_in, how).await;
		let (stolen, other) = (start(&sign_in, &user).await, start(&sign_in, &user).await);
		let email = format!("new-{how}@example.com");
		let token = ask(&sign_in, &stolen, &email).await;
		let id = id_of(&sign_in, &stolen).await;
		let end = async |column: &str| {
			let sql = format!("UPDATE security_tokens SET {column} = 1 WHERE session_id = '{id}'");
			run(&db, sql).await;
		};
		match how {
			"by-id" => assert!(sign_in.revoke_session_by_id(&user.id, &id).await.unwrap()),
			"sign-out" => assert!(sign_in.revoke_session(stolen.expose()).await.unwrap()),
			"everywhere" => assert_eq!(sign_in.revoke_sessions(&user.id).await.unwrap(), 2),
			"expiry" => end("expires_at").await,
			_ => end("idle_expires_at").await,
		}
		let mut sessions = vec![start(&sign_in, &user).await];
		if how != "everywhere" {
			sessions.push(other);
		}
		for session in &sessions {
			assert_error!(
				confirm(&sign_in, session, &email, &token).await,
				IdentityError::InvalidToken
			);
			assert!(is_live(&sign_in, session).await, "{how}");
		}
		assert_eq!(reload(&sign_in, &user).await, user, "{how}");
		// The user can still do it.
		let token = ask(&sign_in, &sessions[0], &email).await;
		assert!(
			confirm(&sign_in, &sessions[0], &email, &token)
				.await
				.is_ok()
		);
	}
}

/// RT-605, RT-701: a thief who keeps asking while the owner signs out everywhere. Tokens that arrive
/// afterwards used to work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_that_arrives_after_the_sign_out_is_worth_nothing() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut tried = 0;
	for round in 0..10 {
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let email = format!("new{round}@example.com");
		let stolen = start(&sign_in, &alice).await;
		let asking = tokio::spawn({
			let (sign_in, email) = (sign_in.clone(), email.clone());
			async move {
				let mut tokens = Vec::new();
				while let Ok(token) = sign_in
					.generate_email_change_token(stolen.expose(), PASSWORD, &email)
					.await
				{
					tokens.push(token);
				}
				tokens
			}
		});
		tokio::time::sleep(Duration::from_millis(5)).await;
		sign_out_everywhere(&sign_in, &alice).await;
		let tokens = asking.await.unwrap();
		let session = start(&sign_in, &alice).await;
		for token in tokens.iter().rev().take(5) {
			tried += 1;
			assert_error!(
				confirm(&sign_in, &session, &email, token).await,
				IdentityError::InvalidToken
			);
		}
		assert_eq!(reload(&sign_in, &alice).await, alice);
	}
	assert!(tried > 0);
}

/// The ID in the token is no secret, but nobody can put in that of a session that lives longer.
#[tokio::test]
async fn a_token_works_only_with_the_session_that_it_was_made_for() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let (stolen, session) = (start(&sign_in, &alice).await, start(&sign_in, &alice).await);
	let token = ask(&sign_in, &stolen, NEW).await;
	let (id, random) = token.expose().split_once('.').unwrap();
	assert_eq!(id, id_of(&sign_in, &stolen).await);
	assert_eq!(random.len(), 64);
	let live = id_of(&sign_in, &session).await;
	for wrong in [
		format!("{live}.{random}"),
		format!("{live}.{id}.{random}"),
		format!("{}.{random}", id.to_lowercase()),
		format!(".{random}"),
		random.to_owned(),
		id.to_owned(),
		String::new(),
	] {
		let result = sign_in.confirm_email_change(session.expose(), NEW, &wrong);
		assert_error!(result.await, IdentityError::InvalidToken);
	}
	assert!(confirm(&sign_in, &session, NEW, &token).await.is_ok());
}

/// Those that a version without IDs started cannot be told apart.
#[tokio::test]
async fn a_session_without_an_id_cannot_ask_but_can_confirm() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let old = start(&sign_in, &alice).await;
	run(&db, "UPDATE security_tokens SET session_id = NULL").await;
	let result = sign_in
		.generate_email_change_token(old.expose(), PASSWORD, NEW)
		.await;
	assert_error!(result, IdentityError::InvalidToken);
	let session = start(&sign_in, &alice).await;
	let token = ask(&sign_in, &session, NEW).await;
	assert!(confirm(&sign_in, &old, NEW, &token).await.is_ok());
}

#[tokio::test]
async fn an_address_of_someone_else_is_refused_before_and_after_the_mail() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let email = "Late@example.com";
	let token = ask(&sign_in, &session, email).await;
	let late = register(&sign_in, "late").await;
	let result = sign_in
		.generate_email_change_token(session.expose(), PASSWORD, email)
		.await;
	assert_error!(result, IdentityError::DuplicateEmail);
	assert_error!(
		confirm(&sign_in, &session, email, &token).await,
		IdentityError::DuplicateEmail
	);
	assert_eq!(reload(&sign_in, &alice).await, alice);
	assert_eq!(reload(&sign_in, &late).await, late);
	assert!(is_live(&sign_in, &session).await);
}

/// Both find the address free, and then the unique index decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_users_cannot_confirm_the_same_address() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..10 {
		let email = format!("same{round}@example.com");
		let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
		let mut tasks = tokio::task::JoinSet::new();
		for name in ["alice", "bob"] {
			let user = register(&sign_in, &format!("{name}{round}")).await;
			let session = start(&sign_in, &user).await;
			let token = ask(&sign_in, &session, &email).await;
			let (sign_in, barrier) = (sign_in.clone(), barrier.clone());
			let email = email.clone();
			tasks.spawn(async move {
				barrier.wait().await;
				confirm(&sign_in, &session, &email, &token).await
			});
		}
		let results = tasks.join_all().await;
		let lost: Vec<_> = results.into_iter().filter_map(Result::err).collect();
		assert!(
			matches!(lost[..], [IdentityError::DuplicateEmail]),
			"{lost:?}"
		);
	}
}

/// What the store has to refuse by itself, because the manager checked it earlier.
#[tokio::test]
async fn the_store_checks_the_token_in_the_same_step() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let (session, bobs) = (start(&sign_in, &alice).await, start(&sign_in, &bob).await);
	ask(&sign_in, &session, NEW).await;
	ask(&sign_in, &bobs, NEW).await;
	let (asked_in, bobs_id) = (
		id_of(&sign_in, &session).await,
		id_of(&sign_in, &bobs).await,
	);
	let hash = async |user: &UserAccount<String>, purpose: &str| {
		let sql = format!(
			"SELECT token_hash FROM security_tokens WHERE user_id = '{}' AND purpose = '{purpose}'",
			user.id
		);
		let hash: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
			.fetch_one(&db.pool)
			.await
			.unwrap();
		hash
	};
	let of_session = hash(&alice, "session").await;
	let confirmation = hash(&alice, "email-change").await;
	let bobs_confirmation = hash(&bob, "email-change").await;
	let store = Users::new(db.pool.clone());
	let stamp = alice.security_stamp.clone().unwrap();
	let change = || {
		let mut change = SessionEmailChange::new(&alice.id, 0);
		change.old_security_stamp = &stamp;
		change.old_token_hash = &of_session;
		change.new_token_hash = "new";
		change.email = NEW;
		change.normalized_email = "NEW@EXAMPLE.COM";
		change.security_stamp = "s";
		change.concurrency_stamp = "c";
		change
	};
	let (mut wrong_stamp, mut wrong_session, mut too_late) = (change(), change(), change());
	wrong_stamp.old_security_stamp = "x";
	wrong_session.old_token_hash = "x";
	too_late.now = i64::MAX;
	for (change, confirmation, asked_in) in [
		(change(), "unknown", asked_in.as_str()),
		(change(), &of_session, &asked_in),
		(change(), &bobs_confirmation, &asked_in),
		(wrong_stamp, &confirmation, &asked_in),
		(wrong_session, &confirmation, &asked_in),
		(too_late, &confirmation, &asked_in),
		(change(), &confirmation, "unknown"),
		(change(), &confirmation, ""),
		(change(), &confirmation, &bobs_id),
	] {
		let changed = store
			.confirm_email_in_session(change, confirmation, asked_in)
			.await;
		assert!(!changed.unwrap());
		assert_eq!(reload(&sign_in, &alice).await, alice);
		assert!(is_live(&sign_in, &session).await);
	}
	let expire = "UPDATE security_tokens SET expires_at = expires_at - 1000000 \
	              WHERE purpose = 'email-change'";
	run(&db, expire).await;
	let now = i64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()).unwrap();
	let mut late = change();
	late.now = now;
	let changed = store
		.confirm_email_in_session(late, &confirmation, &asked_in)
		.await;
	assert!(!changed.unwrap());
	run(&db, "UPDATE user_accounts SET lockout_end = 99999999999").await;
	let changed = store
		.confirm_email_in_session(change(), &confirmation, &asked_in)
		.await;
	assert!(!changed.unwrap());
	run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;
	let changed = store
		.confirm_email_in_session(change(), &confirmation, &asked_in)
		.await;
	assert!(changed.unwrap());
	assert!(reload(&sign_in, &alice).await.email_confirmed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_parallel_confirmations_exactly_one_wins() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..20 {
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let email = format!("new{round}@example.com");
		let sessions = [start(&sign_in, &alice).await, start(&sign_in, &alice).await];
		let tokens = [
			ask(&sign_in, &sessions[0], &email).await,
			ask(&sign_in, &sessions[0], &email).await,
		];
		let mut requests = JoinSet::new();
		// The same token twice in one session, in two sessions, and two tokens.
		for i in 0..8 {
			let (sign_in, email) = (sign_in.clone(), email.clone());
			let (session, token) = (sessions[i % 2].clone(), tokens[i / 2 % 2].clone());
			requests.spawn(async move { confirm(&sign_in, &session, &email, &token).await });
		}
		let mut won = Vec::new();
		for result in requests.join_all().await {
			match result {
				Ok(session) => won.push(session),
				Err(error) => assert!(matches!(error, IdentityError::InvalidToken), "{error}"),
			}
		}
		assert_eq!(won.len(), 1, "{round}");
		assert!(is_live(&sign_in, &won[0]).await);
		assert_eq!(sign_in.list_sessions(&alice.id).await.unwrap().len(), 1);
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_users_who_prove_one_address_one_gets_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..20 {
		let email = format!("both{round}@example.com");
		let mut ready = Vec::new();
		for name in ["alice", "bob"] {
			let user = register(&sign_in, &format!("{name}{round}")).await;
			let session = start(&sign_in, &user).await;
			let token = ask(&sign_in, &session, &email).await;
			ready.push((session, token));
		}
		let mut requests = JoinSet::new();
		for (session, token) in ready {
			let (sign_in, email) = (sign_in.clone(), email.clone());
			requests.spawn(async move { confirm(&sign_in, &session, &email, &token).await });
		}
		let results = requests.join_all().await;
		assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
		for result in results {
			assert!(
				matches!(result, Ok(_) | Err(IdentityError::DuplicateEmail)),
				"{result:?}"
			);
		}
	}
}

/// On MySQL it can end with a deadlock, as documented: then try again, but not for ever.
async fn sign_out_everywhere(sign_in: &SignIn, user: &UserAccount<String>) {
	let mut last = None;
	for _ in 0..20 {
		match sign_in.revoke_sessions(&user.id).await {
			Ok(_) => return,
			Err(error) => last = Some(error),
		}
	}
	panic!("signing out fails every time: {last:?}");
}

/// Something else that changes the user or ends the sessions. Returns whether it changed anything.
async fn change_otherwise(
	sign_in: &SignIn,
	how: &str,
	user: &UserAccount<String>,
	session: &SecretToken,
) -> bool {
	match how {
		"set_password" => {
			let users = sign_in.identity_manager();
			match users.set_password(&mut user.clone(), OTHER_PASSWORD).await {
				Ok(()) => true,
				Err(IdentityError::ConcurrencyFailure) => false,
				Err(error) => panic!("{error}"),
			}
		}
		"change_password" => {
			let changed = sign_in
				.change_password(session.expose(), PASSWORD, OTHER_PASSWORD)
				.await;
			match changed {
				Ok(_) => true,
				Err(IdentityError::InvalidToken) => false,
				Err(error) => panic!("{error}"),
			}
		}
		_ => {
			sign_out_everywhere(sign_in, user).await;
			true
		}
	}
}

/// Either comes first. Afterwards the sessions and the address fit who won.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmation_and_another_change_do_not_mix() {
	#[derive(Clone, Copy, Debug, PartialEq)]
	enum Order {
		ConfirmationFirst,
		OtherFirst,
		Together(u32),
	}

	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let orders: Vec<_> = [Order::ConfirmationFirst, Order::OtherFirst]
		.into_iter()
		.chain((0..10).map(Order::Together))
		.collect();
	for how in ["set_password", "change_password", "revoke_sessions"] {
		for (round, order) in orders.iter().copied().enumerate() {
			let what = format!("{how}, {order:?}");
			let alice = register(&sign_in, &format!("{how}{round}")).await;
			let (session, other) = (start(&sign_in, &alice).await, start(&sign_in, &alice).await);
			let email = format!("new-{how}{round}@example.com");
			let token = ask(&sign_in, &session, &email).await;
			let confirming = confirm(&sign_in, &session, &email, &token);
			let changing = change_otherwise(&sign_in, how, &alice, &other);
			let (confirmed, changed) = match order {
				Order::ConfirmationFirst => {
					let confirmed = confirming.await;
					(confirmed, changing.await)
				}
				Order::OtherFirst => {
					let changed = changing.await;
					(confirming.await, changed)
				}
				Order::Together(late) => {
					let pause = Duration::from_micros(u64::from(late) * 400);
					let later = async {
						tokio::time::sleep(pause).await;
						changing.await
					};
					tokio::join!(confirming, later)
				}
			};
			if let Err(error) = &confirmed {
				let deadlock = matches!(error, IdentityError::Store(_))
					&& how == "revoke_sessions"
					&& matches!(order, Order::Together(_));
				assert!(
					deadlock || matches!(error, IdentityError::InvalidToken),
					"{what}: {error}"
				);
			}
			match order {
				Order::ConfirmationFirst => assert!(confirmed.is_ok(), "{what}"),
				Order::OtherFirst => assert!(confirmed.is_err() && changed, "{what}"),
				Order::Together(_) => {}
			}
			let live = if how == "revoke_sessions" {
				0
			} else {
				assert_ne!(confirmed.is_ok(), changed, "{what}");
				usize::from(confirmed.is_ok() || how == "change_password")
			};
			let stored = reload(&sign_in, &alice).await;
			assert_eq!(stored.email.as_ref() == Some(&email), confirmed.is_ok());
			let sessions = sign_in.list_sessions(&alice.id).await.unwrap();
			assert_eq!(sessions.len(), live, "{what}: {confirmed:?}");
		}
	}
}

/// A dead row at most: the token is gone after its use.
#[tokio::test]
async fn a_used_token_leaves_no_row() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let session = start(&sign_in, &alice).await;
	let token = ask(&sign_in, &session, NEW).await;
	confirm(&sign_in, &session, NEW, &token).await.unwrap();
	let store = Users::new(db.pool.clone());
	let purpose = TokenPurpose::EmailChange;
	assert_eq!(store.revoke_tokens(&alice.id, purpose).await.unwrap(), 0);
}

/// RT-721: "sign out everywhere" has to work, also while an address is confirmed from another session
/// than the asking one, which locks both. The database ends such a deadlock with an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_out_everywhere_survives_a_deadlock() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..200_u64 {
		let user = register(&sign_in, &format!("alice{round}")).await;
		let asking = start(&sign_in, &user).await;
		let other = start(&sign_in, &user).await;
		let email = format!("new{round}@example.com");
		let token = ask(&sign_in, &asking, &email).await;
		let confirming = tokio::spawn({
			let sign_in = sign_in.clone();
			async move { confirm(&sign_in, &other, &email, &token).await.is_ok() }
		});
		tokio::time::sleep(Duration::from_micros(round % 50 * 200)).await;
		sign_in.revoke_sessions(&user.id).await.unwrap();
		confirming.await.unwrap();
		assert_eq!(sign_in.list_sessions(&user.id).await.unwrap(), []);
	}
}
