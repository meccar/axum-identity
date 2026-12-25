//! Password reset tokens (SEC-2): random, for one user and purpose, short-lived and usable once.

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::{
	Argon2PasswordHasher, IdentityError, IdentityManager, IdentityOptions, SecretToken,
	SignInResult, TIdentityManager, TSignInManager, UserAccount, UserAccountManager,
};
use tokio::sync::{Barrier, oneshot};

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, fast_hasher, migrated, sign_in,
	sign_in_with,
};

const THIRD_PASSWORD: &str = "Third3#Pass";

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

async fn token_for(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let users = sign_in.identity_manager();
	users.generate_password_reset_token(user).await.unwrap()
}

async fn stored(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let users = sign_in.identity_manager();
	users.find_by_id(&user.id).await.unwrap().unwrap()
}

async fn works(sign_in: &SignIn, name: &str, password: &str) -> bool {
	let result = sign_in.password_sign_in(name, password, false).await;
	result.unwrap() == SignInResult::Success
}

/// Asserts that the token is refused and that nothing about the user changed.
async fn assert_refused(sign_in: &SignIn, user: &UserAccount<String>, token: &str) {
	let before = stored(sign_in, user).await;
	let mut copy = before.clone();
	let users = sign_in.identity_manager();
	let error = users
		.reset_password(&mut copy, token, THIRD_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidToken), "{error}");
	assert_eq!(copy, before);
	assert_eq!(stored(sign_in, user).await, before);
}

async fn run(db: &TestDb, sql: &'static str) {
	sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
}

async fn count(db: &TestDb, sql: &'static str) -> i64 {
	sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

#[tokio::test]
async fn a_token_resets_the_password_once() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let token = token_for(&sign_in, &alice).await;
	let old_stamp = alice.security_stamp.clone();
	let users = sign_in.identity_manager();
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(alice, stored(&sign_in, &alice).await);
	assert_ne!(alice.security_stamp, old_stamp);
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
	assert!(!works(&sign_in, "alice", PASSWORD).await);
	assert_eq!(bob, stored(&sign_in, &bob).await);
	assert_refused(&sign_in, &alice, token.expose()).await;
}

#[tokio::test]
async fn wrong_tokens_and_the_security_stamp_are_refused() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	let stamp = alice.security_stamp.clone().unwrap();
	let hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	let upper = token.expose().to_uppercase();
	let padded = format!("{} ", token.expose());
	let short = &token.expose()[1..];
	// A database reader sees the hash and the stamp. Neither may work as a token.
	for wrong in [
		"",
		"wrong",
		&stamp,
		&hash,
		&upper,
		&padded,
		short,
		"' OR 1=1 --",
	] {
		assert_refused(&sign_in, &alice, wrong).await;
	}
	assert!(works(&sign_in, "alice", PASSWORD).await);
}

#[tokio::test]
async fn only_a_hash_of_the_token_is_stored() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	let (hash, purpose, lifetime): (String, String, i64) =
		sqlx::query_as("SELECT token_hash, purpose, expires_at - created_at FROM security_tokens")
			.fetch_one(&db.pool)
			.await
			.unwrap();
	assert_eq!(token.expose().len(), 64);
	assert_eq!(hash.len(), 64);
	assert_ne!(hash, token.expose());
	assert_eq!((purpose.as_str(), lifetime), ("password-reset", 3600));
}

#[tokio::test]
async fn an_expired_token_is_refused_and_can_be_purged() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	run(&db, "UPDATE security_tokens SET expires_at = created_at").await;
	assert_refused(&sign_in, &alice, token.expose()).await;
	let live = token_for(&sign_in, &alice).await;
	let users = sign_in.identity_manager();
	assert_eq!(users.delete_expired_tokens().await.unwrap(), 1);
	let mut alice = alice;
	users
		.reset_password(&mut alice, live.expose(), OTHER_PASSWORD)
		.await
		.unwrap();

	let mut options = IdentityOptions::default();
	options.token.password_reset_lifetime_secs = 0;
	let sign_in = sign_in_with(&db.pool, options);
	let token = token_for(&sign_in, &alice).await;
	assert_refused(&sign_in, &alice, token.expose()).await;
}

/// Pauses while hashing the new password, which is after the early check of the token.
#[derive(Clone)]
struct PausingHasher {
	inner: Argon2PasswordHasher,
	gate: Arc<Mutex<Option<Gate>>>,
}

type Gate = (oneshot::Sender<()>, mpsc::Receiver<()>);

impl PasswordHasher for PausingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		let gate = self.gate.lock().unwrap().take();
		if let Some((reached, resume)) = gate {
			reached.send(()).unwrap();
			tokio::task::block_in_place(|| resume.recv_timeout(Duration::from_secs(30)).unwrap());
		}
		self.inner.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.inner.verify_password(password, password_hash)
	}
}

/// Resets alice's password, running `change` between the early check and the write.
async fn change_during_reset(
	db: &TestDb,
	alice: &UserAccount<String>,
	token: &SecretToken,
	change: impl Future<Output = ()>,
) -> Result<(), IdentityError<sqlx::Error>> {
	let (reached, wait_until_reached) = oneshot::channel();
	let (resume, wait_until_resumed) = mpsc::channel();
	let hasher = PausingHasher {
		inner: fast_hasher(),
		gate: Arc::new(Mutex::new(Some((reached, wait_until_resumed)))),
	};
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let users = IdentityManager::with_hasher(users, hasher);
	let (mut alice, token) = (alice.clone(), token.clone());
	let reset = tokio::spawn(async move {
		users
			.reset_password(&mut alice, token.expose(), THIRD_PASSWORD)
			.await
	});
	wait_until_reached.await.unwrap();
	change.await;
	resume.send(()).unwrap();
	reset.await.unwrap()
}

/// The early check is not enough: the write has to check again.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_dies_during_the_reset_is_refused() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;

	let token = token_for(&sign_in, &alice).await;
	let expire = run(&db, "UPDATE security_tokens SET expires_at = created_at");
	let error = change_during_reset(&db, &alice, &token, expire).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	assert!(works(&sign_in, "alice", PASSWORD).await);

	let token = token_for(&sign_in, &alice).await;
	let copy = alice.clone();
	let change = async {
		users
			.set_password(&mut alice, OTHER_PASSWORD)
			.await
			.unwrap();
	};
	let error = change_during_reset(&db, &copy, &token, change).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
	assert!(!works(&sign_in, "alice", THIRD_PASSWORD).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_write_keeps_the_password_and_the_token() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	let hide = run(&db, "ALTER TABLE security_tokens RENAME TO hidden");
	let error = change_during_reset(&db, &alice, &token, hide).await;
	assert!(matches!(error, Err(IdentityError::Store(_))), "{error:?}");
	run(&db, "ALTER TABLE hidden RENAME TO security_tokens").await;
	assert!(works(&sign_in, "alice", PASSWORD).await);
	sign_in
		.identity_manager()
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
}

#[tokio::test]
async fn a_token_works_only_for_its_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let token = token_for(&sign_in, &alice).await;
	assert_refused(&sign_in, &bob, token.expose()).await;
	// The attempt on bob did not use it up.
	let users = sign_in.identity_manager();
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(works(&sign_in, "bob", PASSWORD).await);
}

/// Every change that can follow a compromise must end the tokens issued before it.
#[tokio::test]
async fn changing_the_password_email_or_stamp_invalidates_tokens() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;

	let token = token_for(&sign_in, &alice).await;
	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_refused(&sign_in, &alice, token.expose()).await;

	let token = token_for(&sign_in, &alice).await;
	users.set_password(&mut alice, PASSWORD).await.unwrap();
	assert_refused(&sign_in, &alice, token.expose()).await;

	let token = token_for(&sign_in, &alice).await;
	users
		.set_email(&mut alice, Some("new@example.com"))
		.await
		.unwrap();
	assert_refused(&sign_in, &alice, token.expose()).await;

	let token = token_for(&sign_in, &alice).await;
	users.update_security_stamp(&mut alice).await.unwrap();
	assert_refused(&sign_in, &alice, token.expose()).await;

	// Using one token invalidates the others.
	let first = token_for(&sign_in, &alice).await;
	let second = token_for(&sign_in, &alice).await;
	users
		.reset_password(&mut alice, second.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert_refused(&sign_in, &alice, first.expose()).await;
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
}

/// Each task tries its own password, so the result shows whose write counted.
async fn race(sign_in: &SignIn, alice: &UserAccount<String>, tokens: Vec<SecretToken>) {
	let start = Arc::new(Barrier::new(tokens.len()));
	let tasks: Vec<_> = tokens
		.into_iter()
		.enumerate()
		.map(|(n, token)| {
			let (sign_in, mut alice, start) = (sign_in.clone(), alice.clone(), start.clone());
			tokio::spawn(async move {
				let password = format!("Racing{n}#Pass");
				start.wait().await;
				let users = sign_in.identity_manager();
				let result = users
					.reset_password(&mut alice, token.expose(), &password)
					.await;
				(password, result)
			})
		})
		.collect();
	let mut winners = Vec::new();
	let mut losers = Vec::new();
	for task in tasks {
		match task.await.unwrap() {
			(password, Ok(())) => winners.push(password),
			(password, Err(IdentityError::InvalidToken)) => losers.push(password),
			(_, Err(error)) => panic!("{error}"),
		}
	}
	assert_eq!(winners.len(), 1, "{winners:?}");
	assert!(works(sign_in, "alice", &winners[0]).await);
	for password in losers {
		assert!(!works(sign_in, "alice", &password).await);
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_of_many_simultaneous_requests_uses_a_token() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	for _ in 0..10 {
		let alice = stored(&sign_in, &alice).await;
		let token = token_for(&sign_in, &alice).await;
		race(&sign_in, &alice, vec![token; 8]).await;
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_of_a_users_tokens_works_when_used_together() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	for _ in 0..5 {
		let alice = stored(&sign_in, &alice).await;
		let mut tokens = Vec::new();
		for _ in 0..6 {
			tokens.push(token_for(&sign_in, &alice).await);
		}
		race(&sign_in, &alice, tokens).await;
	}
}

#[tokio::test]
async fn a_refused_password_leaves_the_token_usable() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	let users = sign_in.identity_manager();
	let error = users
		.reset_password(&mut alice, token.expose(), "weak")
		.await
		.unwrap_err();
	assert!(
		matches!(error, IdentityError::PasswordValidation(_)),
		"{error}"
	);
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
}

#[tokio::test]
async fn an_administrator_lockout_blocks_a_reset_but_an_automatic_one_does_not() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	users
		.set_lockout_end(&mut alice, Some(i64::MAX))
		.await
		.unwrap();
	let error = users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::InvalidToken), "{error}");
	// Lifting the lockout does not bring the token back.
	users.set_lockout_end(&mut alice, None).await.unwrap();
	assert_refused(&sign_in, &alice, token.expose()).await;
	let token = token_for(&sign_in, &alice).await;
	for _ in 0..5 {
		users.access_failed(&mut alice).await.unwrap();
	}
	assert!(users.is_locked_out(&alice));
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(stored(&sign_in, &alice).await.auto_lockout_end.is_some());
}

#[tokio::test]
async fn a_token_is_not_issued_from_an_outdated_or_deleted_user() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let stale = alice.clone();
	users.update_security_stamp(&mut alice).await.unwrap();
	let mut no_stamp = alice.clone();
	no_stamp.security_stamp = None;
	for user in [&stale, &no_stamp] {
		let error = users.generate_password_reset_token(user).await.unwrap_err();
		assert!(
			matches!(error, IdentityError::SecurityStampMismatch),
			"{error}"
		);
	}
	token_for(&sign_in, &alice).await;
	users.delete(&alice).await.unwrap();
	assert_eq!(count(&db, "SELECT COUNT(*) FROM security_tokens").await, 0);
	let error = users
		.generate_password_reset_token(&alice)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::UserNotFound), "{error}");
}

/// A database error must never count as success, use up the token or change the password.
#[tokio::test]
async fn a_database_failure_changes_nothing_and_keeps_the_token() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let token = token_for(&sign_in, &alice).await;
	run(&db, "ALTER TABLE security_tokens RENAME TO hidden").await;
	let error = users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::Store(_)), "{error}");
	let error = users
		.generate_password_reset_token(&alice)
		.await
		.unwrap_err();
	assert!(matches!(error, IdentityError::Store(_)), "{error}");
	run(&db, "ALTER TABLE hidden RENAME TO security_tokens").await;
	assert!(works(&sign_in, "alice", PASSWORD).await);
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lockout_during_the_reset_stops_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let copy = alice.clone();
	let token = token_for(&sign_in, &alice).await;
	let lock = async {
		let users = sign_in.identity_manager();
		users
			.set_lockout_end(&mut alice, Some(i64::MAX))
			.await
			.unwrap();
	};
	let error = change_during_reset(&db, &copy, &token, lock).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);

	// Also a lockout written by something that does not renew the stamp.
	let bob = register(&sign_in, "bob").await;
	let token = token_for(&sign_in, &bob).await;
	let lock = run(
		&db,
		"UPDATE user_accounts SET lockout_end = 9999999999 WHERE user_name = 'bob'",
	);
	let error = change_during_reset(&db, &bob, &token, lock).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	for user in [&alice, &bob] {
		let hash = stored(&sign_in, user).await.password_hash;
		assert_eq!(hash, user.password_hash);
	}
}

/// Resets, requests for tokens and the clean-up lock the same rows. They must not deadlock.
#[tokio::test(flavor = "multi_thread")]
async fn resets_requests_and_clean_up_can_run_together() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..10 {
		let alice = register(&sign_in, &format!("user{round}")).await;
		let token = token_for(&sign_in, &alice).await;
		let mut resets = tokio::task::JoinSet::new();
		let mut others = tokio::task::JoinSet::new();
		for _ in 0..4 {
			let (users, mut user, token) = (sign_in.clone(), alice.clone(), token.clone());
			resets.spawn(async move {
				let users = users.identity_manager();
				users
					.reset_password(&mut user, token.expose(), OTHER_PASSWORD)
					.await
			});
			let (users, user) = (sign_in.clone(), alice.clone());
			others.spawn(async move {
				let users = users.identity_manager();
				let issued = users.generate_password_reset_token(&user).await.map(drop);
				users.delete_expired_tokens().await.unwrap();
				issued
			});
		}
		let results = resets.join_all().await;
		assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
		for error in results.into_iter().filter_map(Result::err) {
			assert!(matches!(error, IdentityError::InvalidToken), "{error}");
		}
		for error in others.join_all().await.into_iter().filter_map(Result::err) {
			assert!(
				matches!(error, IdentityError::SecurityStampMismatch),
				"{error}"
			);
		}
	}
}

/// A copy from before the reset still holds the old password.
#[tokio::test]
async fn a_copy_from_before_the_reset_cannot_be_saved() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let mut old = alice.clone();
	let token = token_for(&sign_in, &alice).await;
	users
		.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
	let error = users.update(&mut old).await.unwrap_err();
	assert!(
		matches!(error, IdentityError::ConcurrencyFailure),
		"{error}"
	);
	assert!(works(&sign_in, "alice", OTHER_PASSWORD).await);
}
