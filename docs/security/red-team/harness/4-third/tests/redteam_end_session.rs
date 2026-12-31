//! Red-team proofs of concept against the changed browser example. Self-contained: does not touch
//! other test wiring. SQLite only, like the example.
#![cfg(all(feature = "sqlite", feature = "web", feature = "mfa"))]

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{SecretKeys, TIdentityManager, UserAccount};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

#[allow(dead_code)]
#[path = "../examples/browser_app.rs"]
mod browser_app;

const ORIGIN: &str = "https://app.example.com";

fn keys() -> SecretKeys {
	let key = std::array::from_fn(|i| i.to_le_bytes()[0]);
	SecretKeys::new("test", &key).unwrap()
}

fn code(secret: &str) -> String {
	let digits = secret.bytes().map(|c| match c {
		b'A'..=b'Z' => c - b'A',
		_ => c - b'2' + 26,
	});
	let bits: Vec<u8> = digits
		.flat_map(|digit| (0..5).rev().map(move |i| (digit >> i) & 1))
		.collect();
	let (bytes, _) = bits.as_chunks::<8>();
	let bytes: Vec<u8> = bytes
		.iter()
		.map(|byte| byte.iter().fold(0, |all, bit| all << 1 | bit))
		.collect();
	let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
	code_at(&bytes, step_at(i64::try_from(now).unwrap()))
}

struct Browser {
	app: Router,
	cookie: Option<String>,
	challenge: Option<String>,
	csrf_token: String,
}

impl Browser {
	fn new(app: &Router, address: [u8; 4]) -> Self {
		let address = SocketAddr::from((address, 4711));
		Self {
			app: app.clone().layer(MockConnectInfo(address)),
			cookie: None,
			challenge: None,
			csrf_token: String::new(),
		}
	}

	async fn call(&mut self, method: &str, path: &str, body: Value) -> (u16, Value) {
		let mut request = Request::builder()
			.method(method)
			.uri(path)
			.header("origin", ORIGIN)
			.header("sec-fetch-site", "same-origin")
			.header("x-csrf-token", &self.csrf_token)
			.header("content-type", "application/json");
		for cookie in [&self.cookie, &self.challenge].into_iter().flatten() {
			request = request.header("cookie", cookie);
		}
		let request = request.body(Body::from(body.to_string())).unwrap();
		let response = self.app.clone().oneshot(request).await.unwrap();
		for cookie in response.headers().get_all(SET_COOKIE) {
			let cookie = cookie.to_str().unwrap();
			let (pair, attributes) = cookie.split_once(';').unwrap();
			if pair.starts_with("__Host-two-factor=") {
				let removed = attributes.contains("Max-Age=0");
				self.challenge = (!removed).then(|| pair.to_owned());
				continue;
			}
			let removed = attributes.contains("Max-Age=0");
			self.cookie = (!removed).then(|| pair.to_owned());
		}
		let status = response.status().as_u16();
		let bytes = axum::body::to_bytes(response.into_body(), 65536).await;
		let bytes = bytes.unwrap().to_vec();
		let body = serde_json::from_slice(&bytes)
			.unwrap_or_else(|_| String::from_utf8(bytes).unwrap().into());
		(status, body)
	}

	async fn load(&mut self) -> (u16, Value) {
		let (status, me) = self.call("GET", "/me", Value::Null).await;
		if let Some(token) = me["csrf_token"].as_str() {
			token.clone_into(&mut self.csrf_token);
		}
		(status, me)
	}

	async fn login(&mut self, password: &str) -> u16 {
		let body = json!({"user_name": "alice", "password": password});
		let (status, _) = self.call("POST", "/login", body).await;
		self.load().await;
		status
	}

	async fn sessions(&mut self) -> Vec<Value> {
		let (_, sessions) = self.call("GET", "/sessions", Value::Null).await;
		sessions.as_array().cloned().unwrap_or_default()
	}
}

async fn setup() -> (SqlitePool, Router) {
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1)
		.idle_timeout(None)
		.max_lifetime(None)
		.connect("sqlite::memory:")
		.await
		.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	let sign_in = browser_app::sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in
		.identity_manager()
		.create(&mut alice, "correct horse battery")
		.await
		.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let app = browser_app::app(sign_in, browsers, keys());
	(pool, app)
}

/// FINDING CANDIDATE: a thief who only knows the user name (not the password) can trigger the
/// auto-lockout by sending wrong passwords to /login, locking the real owner out, within the
/// example's own rate limits. Breaks "cannot keep the owner from signing in".
#[tokio::test(flavor = "multi_thread")]
async fn thief_locks_owner_out_with_wrong_logins() {
	let (_pool, app) = setup().await;
	let password = "correct horse battery";
	// Control: owner can sign in before the attack.
	let mut owner0 = Browser::new(&app, [192, 0, 2, 2]);
	assert_eq!(owner0.login(password).await, 204, "owner can sign in before");

	// Thief, from its own single address, sends wrong passwords for "alice".
	let mut thief = Browser::new(&app, [192, 0, 2, 1]);
	let mut statuses = Vec::new();
	for i in 0..8 {
		let body = json!({"user_name": "alice", "password": format!("wrong {i}")});
		let (status, _) = thief.call("POST", "/login", body).await;
		statuses.push(status);
	}
	eprintln!("thief wrong-login statuses: {statuses:?}");

	// Now the owner, from a DIFFERENT address with the CORRECT password, tries to sign in.
	let mut owner = Browser::new(&app, [192, 0, 2, 3]);
	let body = json!({"user_name": "alice", "password": password});
	let (status, body) = owner.call("POST", "/login", body).await;
	eprintln!("owner correct-password login after attack: {status} {body:?}");
	// Document the outcome; assertion chosen to FAIL if the owner is locked out (to flag the finding).
	assert_eq!(status, 204, "owner should still be able to sign in with the right password");
}

/// Guesses through the new route plus /password/confirm must not exceed five in one session.
#[tokio::test(flavor = "multi_thread")]
async fn guesses_do_not_exceed_five_across_routes() {
	let (pool, app) = setup().await;
	let password = "correct horse battery";
	let sign_in = browser_app::sign_in(pool.clone());
	let token = {
		let users = sign_in.identity_manager();
		let mut victim = UserAccount::<String>::create("alice");
		let _ = users; let _ = &mut victim; // reuse existing alice
		// create a second live session for alice to target
		let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
		sign_in.create_session(&found).await.unwrap()
	};
	let _ = token;
	let mut thief = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(thief.login(password).await, 204);
	let sessions = thief.sessions().await;
	let other = sessions.iter().find(|s| s["current"] == false).unwrap();
	let end_path = format!("/sessions/{}/end", other["id"].as_str().unwrap());
	let mut accepted = 0;
	let mut alive = 0;
	for i in 0..10 {
		let (live, _) = thief.call("GET", "/me", Value::Null).await;
		if live == 200 { alive += 1; } else { break; }
		// alternate between the two password routes
		let (status, _) = if i % 2 == 0 {
			thief.call("POST", &end_path, json!({"password": format!("x{i}")})).await
		} else {
			thief.call("POST", "/password/confirm", json!({"password": format!("x{i}")})).await
		};
		if status == 204 || status == 404 { accepted += 1; }
	}
	eprintln!("alive rounds before session died: {alive}");
	assert!(alive <= 5, "thief got more than five guessing rounds: {alive}");
	assert_eq!(accepted, 0, "no wrong guess should have been accepted");
}

/// With 2FA on, a thief holding the password but no code must not end another session.
/// The 2FA gate runs before any revoke, so a dummy target id suffices.
#[tokio::test(flavor = "multi_thread")]
async fn end_session_2fa_gate_holds() {
	let (_pool, app) = setup().await;
	let password = "correct horse battery";
	let mut owner = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(password).await, 204);
	let (_, enrollment) = owner
		.call("POST", "/two-factor/enroll", json!({"password": password}))
		.await;
	let secret = enrollment["secret"].as_str().unwrap().to_owned();
	let (st, _codes) = owner
		.call("POST", "/two-factor/confirm", json!({"code": code(&secret)}))
		.await;
	assert_eq!(st, 200);
	owner.load().await;
	let path = "/sessions/01JZZZZZZZZZZZZZZZZZZZZZZZ/end"; // dummy target id

	// password, no code -> 403 (ProofRequired gate)
	assert_eq!(owner.call("POST", path, json!({"password": password})).await.0, 403);
	// password + empty string code -> must not succeed
	let (empty_status, _) = owner.call("POST", path, json!({"password": password, "code": ""})).await;
	eprintln!("password + empty code status: {empty_status}");
	assert_ne!(empty_status, 204, "empty code must not end the session");
	assert_ne!(empty_status, 404, "empty code must not pass the factor check");
	// password + wrong code -> 401
	assert_eq!(owner.call("POST", path, json!({"password": password, "code": "000000"})).await.0, 401);
	eprintln!("2FA gate holds: no-code=403, empty-code!=success, wrong-code=401");
}

/// A thief with only a stolen (fresh) session, no password, probes whether the unchanged 2FA routes
/// let them pause the owner's authenticator. Reports the authenticator state afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn no_password_thief_probes_authenticator_pause() {
	let (pool, app) = setup().await;
	let password = "correct horse battery";
	let sign_in = browser_app::sign_in(pool.clone());
	let two_factor = axum_identity::TwoFactorManager::new(sign_in.clone(), keys(), "Browser example");

	// Owner enrols 2FA.
	let mut owner = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(password).await, 204);
	let (_, enrollment) = owner
		.call("POST", "/two-factor/enroll", json!({"password": password}))
		.await;
	let secret = enrollment["secret"].as_str().unwrap().to_owned();
	let (st, codes) = owner
		.call("POST", "/two-factor/confirm", json!({"code": code(&secret)}))
		.await;
	assert_eq!(st, 200);
	let recovery: Vec<String> = codes.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
	owner.load().await;

	// Thief steals the owner's cookie (fresh session), knows no password.
	let mut thief = Browser::new(&app, [192, 0, 2, 2]);
	thief.cookie.clone_from(&owner.cookie);
	thief.load().await;
	let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
	let before = two_factor.status(&found.id).await.unwrap();
	eprintln!("authenticator before: enabled={} authenticator={} paused={:?}", before.enabled, before.authenticator, before.paused_until);

	// Thief sends wrong codes to the no-password 2FA routes.
	let mut statuses = Vec::new();
	for _ in 0..6 {
		let (s, _) = thief.call("POST", "/two-factor/disable", json!({"code": "000000"})).await;
		statuses.push(s);
	}
	let after = two_factor.status(&found.id).await.unwrap();
	eprintln!("disable-route statuses: {statuses:?}");
	eprintln!("authenticator after disable-route: enabled={} authenticator={} paused={:?}", after.enabled, after.authenticator, after.paused_until);

	// Can the owner still recover with a recovery code even if paused?
	let mut owner2 = Browser::new(&app, [192, 0, 2, 3]);
	assert_eq!(owner2.login(password).await, 202, "password step");
	let (code_status, _) = owner2.call("POST", "/login/code", json!({"code": recovery[0]})).await;
	eprintln!("owner recovery-code sign-in after pause: {code_status}");
	assert_eq!(code_status, 204, "owner must still sign in with a recovery code");

	// Flag the finding if the authenticator got paused by a no-password thief.
	assert!(after.paused_until.is_none(), "no-password thief paused the authenticator");
}

// ---- Library-claim checks (SQLite; normalization/reset logic is DB-agnostic in Rust) ----
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::TSignInManager;
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	Argon2PasswordHasher, IdentityError, IdentityOptions, SignInManager, SignInResult,
	UserAccountManager,
};

async fn mem_pool() -> SqlitePool {
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1)
		.idle_timeout(None)
		.max_lifetime(None)
		.connect("sqlite::memory:")
		.await
		.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

/// README/doc claim: reset_password sets a FIRST password on a passwordless account.
#[tokio::test(flavor = "multi_thread")]
async fn reset_password_sets_a_first_password() {
	let pool = mem_pool().await;
	let store = SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool.clone());
	let users = UserAccountManager::new(SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool.clone()));
	let sign_in = SignInManager::new(
		UserAccountManager::new(SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool.clone())),
		Argon2PasswordHasher::default(),
		IdentityOptions::default(),
	);
	let _ = &users;

	// A passwordless user, inserted directly (as an external-login user would be).
	let mut user = UserAccount::<String>::create("carol");
	user.normalized_user_name = Some("CAROL".into());
	user.security_stamp = Some("stamp-1".into());
	user.concurrency_stamp = Some("conc-1".into());
	user.password_hash = None;
	Repository::create(&store, &user).await.unwrap();

	assert!(!sign_in.identity_manager().has_password(&user), "starts passwordless");
	// Password sign-in must fail before a password exists.
	let before = sign_in.password_sign_in("carol", "first good password", false).await.unwrap();
	eprintln!("sign-in before reset: {before:?}");
	assert_ne!(before, SignInResult::Success);

	let token = sign_in
		.identity_manager()
		.generate_password_reset_token(&user)
		.await
		.unwrap();
	sign_in
		.identity_manager()
		.reset_password(&mut user, token.expose(), "first good password")
		.await
		.unwrap();

	let after = sign_in.password_sign_in("carol", "first good password", false).await.unwrap();
	eprintln!("sign-in after reset: {after:?}");
	assert_eq!(after, SignInResult::Success, "reset set a usable first password");
}

/// New contract test's claim, at the library level on SQLite: the two forms of Greek sigma are one
/// letter, so the alternate spelling cannot be registered separately.
#[tokio::test(flavor = "multi_thread")]
async fn sigma_forms_are_one_letter() {
	let pool = mem_pool().await;
	let mut options = IdentityOptions::default();
	options.user.allowed_user_name_characters = "βόλοςσΒΌΛΟΣ".into();
	let sign_in = SignInManager::new(
		UserAccountManager::new(SqlUserAccountStore::<sqlx::Sqlite, String>::new(pool.clone())),
		Argon2PasswordHasher::default(),
		options,
	);
	let users = sign_in.identity_manager();
	let register = async |name: &str, email: &str| {
		let mut u = UserAccount::<String>::create(name);
		u.email = Some(email.into());
		users.create(&mut u, "a decent password here").await.map(|()| u.id)
	};
	let first = register("βόλος", "a@βόλος.example").await.unwrap();
	for name in ["βόλος", "βόλοσ", "ΒΌΛΟΣ"] {
		let found = users.find_by_name(name).await.unwrap().unwrap();
		assert_eq!(found.id, first, "lookup {name}");
		let err = register(name, "b@x.example").await.unwrap_err();
		eprintln!("register {name}: {err:?}");
		assert!(matches!(err, IdentityError::DuplicateUserName), "{name}: {err:?}");
	}
	eprintln!("sigma: both spellings map to one account");
}
