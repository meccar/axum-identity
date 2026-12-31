//! What a session says about itself, its idle limit, and proving one's identity again inside it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::session_store::{
	IdleExtension, NewSession, SessionPasswordChange, SessionRenewal, SessionStore,
};
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecretToken, SessionAuthenticator, SessionInfo,
	SessionStart, SignInManager, SignInResult, TIdentityManager, TSignInManager, UserAccount,
	UserAccountManager,
};
use tokio::task::JoinSet;

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, fast_hasher, migrated,
	set_two_factor, sign_in, sign_in_with,
};

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

async fn info(sign_in: &SignIn, token: &SecretToken) -> Option<SessionInfo> {
	let user = sign_in
		.authenticate_session(token.expose())
		.await
		.unwrap()?;
	Some(user.session().unwrap().clone())
}

fn password() -> SessionStart {
	SessionStart::new([AuthMethod::Password])
}

async fn run(db: &TestDb, sql: impl Into<String>) {
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
		.execute(&db.pool)
		.await
		.unwrap();
}

async fn number(db: &TestDb, sql: &'static str) -> Option<i64> {
	sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

fn now() -> i64 {
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
	i64::try_from(now.unwrap().as_secs()).unwrap()
}

/// Sign-ins whose sessions end after an hour without use.
fn idle_hour(db: &TestDb) -> SignIn {
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 3600;
	sign_in_with(&db.pool, options)
}

#[tokio::test]
async fn a_session_says_when_and_how_the_user_signed_in() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let start = now();
	let token = sign_in.create_session_with(&alice, password()).await;
	let token = token.unwrap();
	let first = info(&sign_in, &token).await.unwrap();
	assert_eq!(first.methods(), Some(&[AuthMethod::Password][..]));
	assert!((start..=now()).contains(&first.authenticated_at().unwrap()));
	assert_eq!(
		first.expires_at(),
		first.authenticated_at().unwrap() + 8 * 3600
	);
	let other = sign_in.create_session_with(&alice, password()).await;
	let other = info(&sign_in, &other.unwrap()).await.unwrap();
	assert_ne!(first.id().unwrap(), other.id().unwrap());
	// The ID is no credential, and nothing in the `Principal` is.
	let user = sign_in.find_session_user(first.id().unwrap()).await;
	assert_eq!(user.unwrap(), None);

	// Unknown stays unknown.
	for token in [
		sign_in.create_session(&alice).await,
		sign_in
			.create_session_with(&alice, SessionStart::new([]))
			.await,
	] {
		let session = info(&sign_in, &token.unwrap()).await.unwrap();
		assert_eq!(
			(session.methods(), session.authenticated_at()),
			(None, None)
		);
		assert!(session.id().is_some());
	}

	let users = sign_in.identity_manager();
	set_two_factor(&db.pool, &mut alice, true).await;
	let error = sign_in.create_session_with(&alice, password()).await;
	assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
	// The host cannot claim a second factor, for nobody.
	for on in [true, false] {
		set_two_factor(&db.pool, &mut alice, on).await;
		for method in [AuthMethod::SecondFactor, AuthMethod::RecoveryCode] {
			let claimed = SessionStart::new([AuthMethod::Password, method]);
			let error = sign_in.create_session_with(&alice, claimed).await;
			assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
		}
	}

	let stale = alice.clone();
	users.update_security_stamp(&mut alice).await.unwrap();
	let error = sign_in.create_session_with(&stale, password()).await;
	assert!(
		matches!(error, Err(IdentityError::SecurityStampMismatch)),
		"{error:?}"
	);
	users.delete(&alice).await.unwrap();
	let error = sign_in.create_session_with(&alice, password()).await;
	assert!(
		matches!(error, Err(IdentityError::UserNotFound)),
		"{error:?}"
	);
}

#[tokio::test]
async fn an_unused_session_ends_and_nothing_revives_it() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	let limit = "SELECT idle_expires_at - created_at FROM security_tokens";
	assert_eq!(number(&db, limit).await, Some(3600));

	// Used shortly before the limit: it moves.
	run(
		&db,
		format!(
			"UPDATE security_tokens SET idle_expires_at = {}",
			now() + 30
		),
	)
	.await;
	assert!(info(&sign_in, &token).await.is_some());
	let limit = "SELECT idle_expires_at FROM security_tokens";
	let moved = number(&db, limit).await.unwrap();
	assert!((now() + 3590..=now() + 3600).contains(&moved), "{moved}");
	let used = "SELECT last_used_at FROM security_tokens";
	assert!(number(&db, used).await.unwrap() >= now() - 10);

	// Too late.
	let passed = now();
	run(
		&db,
		format!("UPDATE security_tokens SET idle_expires_at = {passed}"),
	)
	.await;
	let store = Users::new(db.pool.clone());
	let hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	for _ in 0..3 {
		assert_eq!(info(&sign_in, &token).await, None);
		assert_eq!(
			sign_in.find_session_user(token.expose()).await.unwrap(),
			None
		);
		let error = sign_in.confirm_password(token.expose(), PASSWORD).await;
		assert!(
			matches!(error, Err(IdentityError::InvalidToken)),
			"{error:?}"
		);
		let error = sign_in
			.change_password(token.expose(), PASSWORD, OTHER_PASSWORD)
			.await;
		assert!(
			matches!(error, Err(IdentityError::InvalidToken)),
			"{error:?}"
		);
		// Not even if the check was made before the limit, and the write comes after it.
		let counted = store.count_session_attempt(&hash, now(), 5).await;
		assert!(!counted.unwrap());
	}
	assert_eq!(number(&db, limit).await, Some(passed));
	let users = sign_in.identity_manager();
	assert_eq!(users.delete_expired_tokens().await.unwrap(), 1);
}

#[tokio::test]
async fn use_never_extends_the_absolute_limit() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	let end = now() + 60;
	run(
		&db,
		format!("UPDATE security_tokens SET expires_at = {end}, idle_expires_at = {end}"),
	)
	.await;
	assert_eq!(info(&sign_in, &token).await.unwrap().expires_at(), end);
	let token = sign_in.confirm_password(token.expose(), PASSWORD).await;
	let token = token.unwrap();
	let token = sign_in
		.change_password(token.expose(), PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(info(&sign_in, &token).await.unwrap().expires_at(), end);
	run(
		&db,
		format!("UPDATE security_tokens SET expires_at = {}", now()),
	)
	.await;
	assert_eq!(info(&sign_in, &token).await, None);
}

/// A use moves the idle limit, which writes to the session, while something else ends it. Whichever
/// comes first, the session is over afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn use_never_saves_a_session_that_is_being_ended() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let manager = sign_in.identity_manager();
	for (how, state) in [
		("by its ID", "idle_expires_at = {soon}"),
		("everywhere", "idle_expires_at = {soon}"),
		("not used", "idle_expires_at = {now}"),
		("too old", "idle_expires_at = {soon}, expires_at = {now}"),
	] {
		let mut successes = 0;
		for round in 0..20_u64 {
			let token = sign_in.create_session(&alice).await.unwrap();
			let id = info(&sign_in, &token).await.unwrap();
			let id = id.id().unwrap();
			let state = state
				.replace("{soon}", &(now() + 30).to_string())
				.replace("{now}", &now().to_string());
			run(&db, format!("UPDATE security_tokens SET {state}")).await;
			let mut requests = JoinSet::new();
			for _ in 0..3 {
				let (sign_in, token) = (sign_in.clone(), token.expose().to_owned());
				requests.spawn(async move {
					let found = sign_in.authenticate_session(&token).await.unwrap();
					found.is_some()
				});
			}
			tokio::time::sleep(std::time::Duration::from_micros(round % 10 * 200)).await;
			match how {
				"by its ID" => {
					let ended = sign_in.revoke_session_by_id(&alice.id, id).await;
					assert!(ended.unwrap());
				}
				"everywhere" => assert_eq!(sign_in.revoke_sessions(&alice.id).await.unwrap(), 1),
				_ => assert_eq!(manager.delete_expired_tokens().await.unwrap(), 1),
			}
			let live = requests.join_all().await;
			successes += live.iter().filter(|live| **live).count();
			assert_eq!(info(&sign_in, &token).await, None, "{how}, round {round}");
			let left = "SELECT COUNT(*) FROM security_tokens";
			assert_eq!(number(&db, left).await, Some(0), "{how}, round {round}");
		}
		// Otherwise this would show nothing.
		let ended_already = matches!(how, "not used" | "too old");
		assert_eq!(successes == 0, ended_already, "{how}: {successes}");
	}
}

async fn stored_hash(db: &TestDb) -> String {
	sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap()
}

/// Time can pass between reading a session and writing to it, so each statement has to check
/// everything itself. These call the store directly, with times of their own.
#[tokio::test]
async fn the_store_extends_only_a_live_session_with_a_limit_ahead() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	sign_in.create_session(&alice).await.unwrap();
	let store = Users::new(db.pool.clone());
	let hash = stored_hash(&db).await;
	let mut extension = IdleExtension::new(1000, 5000);
	extension.only_before = 4000;
	let good = "purpose = 'session', idle_expires_at = 1001, expires_at = 1001";
	for (change, why) in [
		("idle_expires_at = 1000", "the idle limit has passed"),
		("expires_at = 1000", "the absolute limit has passed"),
		("idle_expires_at = NULL", "there is no idle limit"),
		("idle_expires_at = 4000", "the limit moved a moment ago"),
		("purpose = 'password_reset'", "not a session"),
	] {
		run(&db, format!("UPDATE security_tokens SET {good}")).await;
		run(&db, format!("UPDATE security_tokens SET {change}")).await;
		let limit = "SELECT idle_expires_at FROM security_tokens";
		let before = number(&db, limit).await;
		assert!(
			!store.extend_session(&hash, extension).await.unwrap(),
			"{why}"
		);
		assert_eq!(number(&db, limit).await, before, "{why}");
	}
	run(&db, format!("UPDATE security_tokens SET {good}")).await;
	assert!(!store.extend_session("other", extension).await.unwrap());
	// Of parallel requests that all saw the old limit, one writes.
	let mut requests = JoinSet::new();
	for _ in 0..8 {
		let (store, hash) = (store.clone(), hash.clone());
		requests.spawn(async move { store.extend_session(&hash, extension).await.unwrap() });
	}
	let wrote = requests.join_all().await;
	assert_eq!(wrote.iter().filter(|wrote| **wrote).count(), 1);
}

#[tokio::test]
async fn the_store_renews_only_a_live_session_of_an_unchanged_user() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	sign_in.create_session(&alice).await.unwrap();
	let store = Users::new(db.pool.clone());
	let hash = stored_hash(&db).await;
	let stamp = alice.security_stamp.as_deref().unwrap();
	let renewal = || {
		let mut renewal = SessionRenewal::new(&alice.id, 1000);
		renewal.security_stamp = stamp;
		renewal.old_token_hash = &hash;
		renewal.new_token_hash = "new";
		renewal
	};
	let change = || {
		let mut change = SessionPasswordChange::new(&alice.id, 1000);
		change.old_security_stamp = stamp;
		change.old_token_hash = &hash;
		change.new_token_hash = "new";
		change.password_hash = "changed";
		change.security_stamp = "changed";
		change.concurrency_stamp = "changed";
		change
	};
	let good = [
		"UPDATE security_tokens SET purpose = 'session', idle_expires_at = 1001, expires_at = 1001"
			.to_owned(),
		format!("UPDATE security_tokens SET security_stamp = '{stamp}'"),
		"UPDATE user_accounts SET lockout_end = NULL".to_owned(),
	];
	let refused = async |renewal: SessionRenewal<'_, String>,
	                     change: SessionPasswordChange<'_, String>,
	                     why: &str| {
		assert!(!store.renew_session(renewal).await.unwrap(), "{why}");
		let changed = store.change_password_in_session(change).await;
		assert!(!changed.unwrap(), "{why}");
		assert_eq!(stored_hash(&db).await, hash, "{why}");
		let user = store.find_by_id(&alice.id).await.unwrap().unwrap();
		assert_eq!(user.password_hash, alice.password_hash, "{why}");
	};
	for (state, why) in [
		("security_tokens SET idle_expires_at = 1000", "idle limit"),
		("security_tokens SET expires_at = 1000", "absolute limit"),
		("security_tokens SET purpose = 'password_reset'", "purpose"),
		("security_tokens SET security_stamp = 'old'", "old session"),
		("user_accounts SET lockout_end = 1001", "locked"),
	] {
		for sql in &good {
			run(&db, sql).await;
		}
		run(&db, format!("UPDATE {state}")).await;
		refused(renewal(), change(), why).await;
	}
	for sql in &good {
		run(&db, sql).await;
	}
	let mut wrong = (renewal(), change());
	(wrong.0.security_stamp, wrong.1.old_security_stamp) = ("old", "old");
	refused(wrong.0, wrong.1, "the user changed").await;
	let mut wrong = (renewal(), change());
	(wrong.0.old_token_hash, wrong.1.old_token_hash) = ("other", "other");
	refused(wrong.0, wrong.1, "unknown token").await;
	// Even if both had the same stamp, as imported users might.
	let same = format!("UPDATE user_accounts SET security_stamp = '{stamp}'");
	run(&db, same).await;
	let mut wrong = (renewal(), change());
	(wrong.0.user_id, wrong.1.user_id) = (&bob.id, &bob.id);
	refused(wrong.0, wrong.1, "someone else's session").await;
	assert!(store.renew_session(renewal()).await.unwrap());
	assert_eq!(stored_hash(&db).await, "new");
}

/// The password can change between the manager's check and the insert.
#[tokio::test]
async fn the_store_starts_no_session_for_a_user_who_changed() {
	let db = db!(migrated());
	let alice = register(&sign_in(&db.pool), "alice").await;
	let store = Users::new(db.pool.clone());
	let session = |stamp| {
		let mut session = NewSession::new(&alice.id, 1000, 2000);
		session.token_hash = "hash";
		session.security_stamp = stamp;
		session.session_id = "id";
		session
	};
	assert!(!store.issue_session(session("old")).await.unwrap());
	let count = "SELECT COUNT(*) FROM security_tokens";
	assert_eq!(number(&db, count).await, Some(0));
	let current = alice.security_stamp.as_deref().unwrap();
	assert!(store.issue_session(session(current)).await.unwrap());
	assert_eq!(number(&db, count).await, Some(1));
}

/// A tenth of a very short limit is no whole second. It is extended all the same.
#[tokio::test]
async fn a_limit_of_a_few_seconds_is_extended() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 9;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	// One second has passed.
	let limit = now() + 8;
	run(
		&db,
		format!("UPDATE security_tokens SET idle_expires_at = {limit}"),
	)
	.await;
	assert!(info(&sign_in, &token).await.is_some());
	let moved = number(&db, "SELECT idle_expires_at FROM security_tokens").await;
	assert!(moved > Some(limit), "{moved:?}");
}

#[tokio::test]
async fn without_the_option_there_is_no_idle_limit() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session_with(&alice, password()).await;
	let token = token.unwrap();
	assert!(info(&sign_in, &token).await.is_some());
	for column in ["idle_expires_at", "last_used_at"] {
		let sql = format!("SELECT {column} FROM security_tokens");
		let value: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
			.fetch_one(&db.pool)
			.await
			.unwrap();
		assert_eq!(value, None, "{column}");
	}
	// Turning the option on does not touch it.
	assert!(info(&idle_hour(&db), &token).await.is_some());
	let limit = "SELECT idle_expires_at FROM security_tokens";
	assert_eq!(number(&db, limit).await, None);
}

#[tokio::test]
async fn a_hundred_requests_write_once() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	run(
		&db,
		format!(
			"UPDATE security_tokens SET idle_expires_at = {}",
			now() + 1800
		),
	)
	.await;
	assert!(info(&sign_in, &token).await.is_some());
	let used = "SELECT last_used_at FROM security_tokens";
	assert!(number(&db, used).await.is_some());
	// Any further write would show here.
	run(&db, "UPDATE security_tokens SET last_used_at = NULL").await;
	for _ in 0..99 {
		assert!(info(&sign_in, &token).await.is_some());
	}
	assert_eq!(number(&db, used).await, None);
}

#[tokio::test]
async fn a_request_succeeds_even_if_its_use_cannot_be_recorded() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	run(
		&db,
		format!(
			"UPDATE security_tokens SET idle_expires_at = {}",
			now() + 60
		),
	)
	.await;
	run(
		&db,
		"ALTER TABLE security_tokens RENAME COLUMN last_used_at TO hidden",
	)
	.await;
	assert!(info(&sign_in, &token).await.is_some());
}

async fn wrong(sign_in: &SignIn, token: &SecretToken, times: usize) {
	for _ in 0..times {
		let error = sign_in.confirm_password(token.expose(), "wrong").await;
		assert!(
			matches!(error, Err(IdentityError::PasswordMismatch)),
			"{error:?}"
		);
	}
}

#[tokio::test]
async fn a_fresh_proof_renews_the_session_and_replaces_the_old_proof() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let old = sign_in.create_session_with(&alice, password()).await;
	let old = old.unwrap();
	run(
		&db,
		"UPDATE security_tokens SET authenticated_at = 1, auth_methods = 'pwd mfa'",
	)
	.await;
	let before = info(&sign_in, &old).await.unwrap();
	assert_eq!(before.authenticated_at(), Some(1));
	wrong(&sign_in, &old, 4).await;
	let start = now();
	let new = sign_in.confirm_password(old.expose(), PASSWORD).await;
	let new = new.unwrap();
	assert_ne!(new.expose(), old.expose());
	assert_eq!(info(&sign_in, &old).await, None);
	let after = info(&sign_in, &new).await.unwrap();
	assert_eq!(
		(after.id(), after.expires_at()),
		(before.id(), before.expires_at())
	);
	assert!(after.authenticated_at().unwrap() >= start);
	assert_eq!(after.methods(), Some(&[AuthMethod::Password][..]));
	// The right password forgives earlier mistakes.
	wrong(&sign_in, &new, 4).await;
	assert!(info(&sign_in, &new).await.is_some());
}

#[tokio::test]
async fn the_fifth_wrong_password_ends_the_session_and_only_that() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let stolen = sign_in.create_session(&alice).await.unwrap();
	let own = sign_in.create_session(&alice).await.unwrap();
	// Both operations count together.
	wrong(&sign_in, &stolen, 2).await;
	for attempt in 3..=5 {
		assert!(info(&sign_in, &stolen).await.is_some(), "{attempt}");
		let error = sign_in
			.change_password(stolen.expose(), "wrong", OTHER_PASSWORD)
			.await;
		assert!(
			matches!(error, Err(IdentityError::PasswordMismatch)),
			"{error:?}"
		);
	}
	assert_eq!(info(&sign_in, &stolen).await, None);
	let error = sign_in
		.change_password(stolen.expose(), PASSWORD, OTHER_PASSWORD)
		.await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	// The owner is neither signed out nor locked out.
	assert!(info(&sign_in, &own).await.is_some());
	let stored = sign_in.identity_manager().find_by_id(&alice.id).await;
	assert_eq!(stored.unwrap(), Some(alice));
}

/// Counts password checks, and takes long enough for requests to overlap.
#[derive(Clone)]
struct SlowHasher(FastHasher, Arc<AtomicUsize>);

impl PasswordHasher for SlowHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		std::thread::sleep(std::time::Duration::from_millis(20));
		self.0.verify_password(password, password_hash)
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_guesses_in_a_session_get_no_more_than_five_checks() {
	let db = db!(migrated());
	let checks = Arc::new(AtomicUsize::new(0));
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let hasher = SlowHasher(fast_hasher(), checks.clone());
	let sign_in = SignInManager::new(users, hasher, IdentityOptions::default());
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	let token = sign_in.create_session(&alice).await.unwrap();
	let mut guesses = JoinSet::new();
	for _ in 0..20 {
		let (sign_in, token) = (sign_in.clone(), token.clone());
		guesses.spawn(async move { sign_in.confirm_password(token.expose(), "wrong").await });
	}
	for result in guesses.join_all().await {
		assert!(
			matches!(
				result,
				Err(IdentityError::PasswordMismatch | IdentityError::InvalidToken)
			),
			"{result:?}"
		);
	}
	assert_eq!(checks.load(Ordering::SeqCst), 5);
	let user = sign_in.find_session_user(token.expose()).await.unwrap();
	assert_eq!(user, None);
}

#[tokio::test]
async fn a_password_change_keeps_this_session_and_ends_the_others() {
	let db = db!(migrated());
	let sign_in = idle_hour(&db);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let old = sign_in.create_session_with(&alice, password()).await;
	let old = old.unwrap();
	let other = sign_in.create_session(&alice).await.unwrap();
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	let before = info(&sign_in, &old).await.unwrap();

	// A refused new password uses up no attempt.
	for _ in 0..6 {
		let error = sign_in
			.change_password(old.expose(), PASSWORD, "weak")
			.await;
		assert!(
			matches!(error, Err(IdentityError::PasswordValidation(_))),
			"{error:?}"
		);
	}
	let new = sign_in
		.change_password(old.expose(), PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(info(&sign_in, &new).await, Some(before));
	for ended in [&old, &other] {
		assert_eq!(info(&sign_in, ended).await, None);
	}
	let error = users
		.reset_password(&mut alice.clone(), reset.expose(), PASSWORD)
		.await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	for (password, expected) in [
		(PASSWORD, SignInResult::InvalidCredentials),
		(OTHER_PASSWORD, SignInResult::Success),
	] {
		let result = sign_in.password_sign_in("alice", password, true).await;
		assert_eq!(result.unwrap(), expected);
	}
	// A copy from before cannot bring the old password back.
	let error = users.set_phone_number(&mut alice, Some("1")).await;
	assert!(
		matches!(error, Err(IdentityError::ConcurrencyFailure)),
		"{error:?}"
	);
}

#[tokio::test]
async fn only_a_live_session_can_prove_or_change_anything() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let refused = async |token: &str, why: &str| {
		let confirmed = sign_in.confirm_password(token, PASSWORD).await;
		let changed = sign_in
			.change_password(token, PASSWORD, OTHER_PASSWORD)
			.await;
		for result in [confirmed, changed] {
			assert!(
				matches!(result, Err(IdentityError::InvalidToken)),
				"{why}: {result:?}"
			);
		}
	};
	refused("", "empty").await;
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	refused(reset.expose(), "reset token").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	run(&db, "UPDATE security_tokens SET expires_at = 1").await;
	refused(token.expose(), "expired").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	sign_in.revoke_session(token.expose()).await.unwrap();
	refused(token.expose(), "signed out").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	run(&db, "UPDATE user_accounts SET lockout_end = 9999999999").await;
	refused(token.expose(), "locked by an administrator").await;
	run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;
	users.update_security_stamp(&mut alice).await.unwrap();
	refused(token.expose(), "changed user").await;

	// Someone who signed in without a password has none to confirm.
	users.remove_password(&mut alice).await.unwrap();
	let token = sign_in.create_session(&alice).await.unwrap();
	wrong(&sign_in, &token, 6).await;
}

/// Fails for some passwords, like one with a maximum length.
#[derive(Clone)]
struct PickyHasher(FastHasher);

impl PasswordHasher for PickyHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.verify_password(password, "")?;
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		if password.len() > 20 {
			return Err("too long".into());
		}
		if password_hash.is_empty() {
			return Ok(PasswordVerificationResult::Failed);
		}
		self.0.verify_password(password, password_hash)
	}
}

/// Otherwise such passwords would reset the count, and guessing would have no end.
#[tokio::test]
async fn a_failing_check_neither_counts_nor_forgives() {
	let db = db!(migrated());
	let plain = sign_in(&db.pool);
	let alice = register(&plain, "alice").await;
	let token = plain.create_session(&alice).await.unwrap();
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let options = IdentityOptions::default();
	let sign_in = SignInManager::new(users, PickyHasher(fast_hasher()), options);
	let long = "Strong1!Pass-that-is-too-long";
	let attempts = "SELECT CAST(attempts AS CHAR(9)) FROM security_tokens";
	let count = async || -> String {
		let text: String = sqlx::query_scalar(attempts)
			.fetch_one(&db.pool)
			.await
			.unwrap();
		text.trim().to_owned()
	};
	wrong(&plain, &token, 4).await;
	for _ in 0..3 {
		let error = sign_in.confirm_password(token.expose(), long).await;
		assert!(
			matches!(error, Err(IdentityError::PasswordHash(_))),
			"{error:?}"
		);
		// The right password, but the new one cannot be hashed.
		let error = sign_in
			.change_password(token.expose(), PASSWORD, long)
			.await;
		assert!(
			matches!(error, Err(IdentityError::PasswordHash(_))),
			"{error:?}"
		);
		assert_eq!(count().await, "4");
	}
	wrong(&plain, &token, 1).await;
	assert_eq!(info(&plain, &token).await, None);
}

/// Requests that were given up after they were counted.
#[tokio::test]
async fn a_session_with_no_attempts_left_ends_at_the_next_one() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let token = sign_in.create_session(&alice).await.unwrap();
	run(&db, "UPDATE security_tokens SET attempts = 5").await;
	let error = sign_in.confirm_password(token.expose(), PASSWORD).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	assert_eq!(info(&sign_in, &token).await, None);
}

/// The hasher runs between the check of the session and the write, so everything can change there.
#[derive(Clone)]
struct MeddlingHasher(FastHasher, sqlx::Pool<crate::backend::Db>, String);

impl PasswordHasher for MeddlingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(self.2.clone()));
		let handle = tokio::runtime::Handle::current();
		handle.block_on(sql.execute(&self.1)).unwrap();
		self.0.verify_password(password, password_hash)
	}
}

#[tokio::test]
async fn a_change_during_the_check_wins() {
	let db = db!(migrated());
	let plain = sign_in(&db.pool);
	for (number, change) in [
		"DELETE FROM security_tokens",
		"UPDATE security_tokens SET expires_at = 1",
		"UPDATE security_tokens SET idle_expires_at = 1",
		"UPDATE security_tokens SET purpose = 'password-reset'",
		"UPDATE user_accounts SET security_stamp = 'new'",
		"UPDATE user_accounts SET lockout_end = 9999999999",
	]
	.into_iter()
	.enumerate()
	{
		for confirm in [true, false] {
			let alice = register(&plain, &format!("alice{number}{confirm}")).await;
			let token = plain.create_session(&alice).await.unwrap();
			let hasher = MeddlingHasher(fast_hasher(), db.pool.clone(), change.into());
			let users = UserAccountManager::new(Users::new(db.pool.clone()));
			let sign_in = SignInManager::new(users, hasher, IdentityOptions::default());
			let result = if confirm {
				sign_in.confirm_password(token.expose(), PASSWORD).await
			} else {
				let new = OTHER_PASSWORD;
				sign_in.change_password(token.expose(), PASSWORD, new).await
			};
			assert!(
				matches!(result, Err(IdentityError::InvalidToken)),
				"{change}: {result:?}"
			);
			// Neither half of a password change remains.
			let stored = plain.identity_manager().find_by_id(&alice.id).await;
			assert_eq!(stored.unwrap().unwrap().password_hash, alice.password_hash);
			run(&db, "DELETE FROM security_tokens").await;
			run(&db, "UPDATE user_accounts SET lockout_end = NULL").await;
		}
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_parallel_renewals_exactly_one_wins() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..12 {
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let token = sign_in.create_session(&alice).await.unwrap();
		let mut requests = JoinSet::new();
		for request in 0..4 {
			let (sign_in, token) = (sign_in.clone(), token.clone());
			requests.spawn(async move {
				if (round + request) % 2 == 0 {
					sign_in.confirm_password(token.expose(), PASSWORD).await
				} else {
					let new = OTHER_PASSWORD;
					sign_in.change_password(token.expose(), PASSWORD, new).await
				}
			});
		}
		let mut winners = Vec::new();
		for result in requests.join_all().await {
			match result {
				Ok(token) => winners.push(token),
				Err(IdentityError::InvalidToken | IdentityError::PasswordMismatch) => {}
				Err(error) => panic!("{error}"),
			}
		}
		assert_eq!(winners.len(), 1);
		assert!(info(&sign_in, &winners[0]).await.is_some());
		assert_eq!(info(&sign_in, &token).await, None);
	}
}

/// RT-209: a clock that was ahead for a moment must not make a proof last for days.
#[tokio::test]
async fn a_proof_from_the_future_is_not_recent() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let start = SessionStart::new([AuthMethod::Password]);
	let token = sign_in.create_session_with(&alice, start).await.unwrap();
	for (ahead, recent) in [(30, true), (600, false), (i64::MAX / 2, false)] {
		let sql = format!("UPDATE security_tokens SET authenticated_at = created_at + {ahead}");
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
		let found = sign_in.find_recently_authenticated_user(token.expose());
		assert_eq!(found.await.is_ok(), recent, "{ahead}");
	}
}
