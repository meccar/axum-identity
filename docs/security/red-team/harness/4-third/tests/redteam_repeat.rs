//! Repetition by the session that wrote the fix: parallel and dropped guesses over HTTP.
#![cfg(all(feature = "sqlite", feature = "web", feature = "mfa"))]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{
	SecretKeys, SessionAuthenticator, SignInManager, TIdentityManager,
	TwoFactorManager, UserAccount, UserAccountManager,
};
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
	let digits = secret.bytes().map(|c| match c { b'A'..=b'Z' => c - b'A', _ => c - b'2' + 26 });
	let bits: Vec<u8> = digits.flat_map(|d| (0..5).rev().map(move |i| (d >> i) & 1)).collect();
	let (bytes, _) = bits.as_chunks::<8>();
	let bytes: Vec<u8> = bytes.iter().map(|b| b.iter().fold(0, |a, bit| a << 1 | bit)).collect();
	let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
	code_at(&bytes, step_at(i64::try_from(now).unwrap()))
}

async fn mem_pool() -> SqlitePool {
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1).idle_timeout(None).max_lifetime(None)
		.connect("sqlite::memory:").await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

async fn file_pool() -> SqlitePool {
	use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
	let n = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
	let dir = std::env::temp_dir().join(format!("rt-add-{n}"));
	std::fs::create_dir_all(&dir).unwrap();
	let opts = SqliteConnectOptions::new().filename(dir.join("id.db"))
		.create_if_missing(true).journal_mode(SqliteJournalMode::Wal).synchronous(SqliteSynchronous::Off);
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(5).connect_with(opts).await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

// ---- counting hasher: increments at the START of each verify (before any work) ----
static VERIFIES: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone)]
struct Counting;
impl PasswordHasher for Counting {
	fn hash_password(&self, p: &str) -> Result<String, String> { Ok(format!("h:{p}")) }
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		VERIFIES.fetch_add(1, Ordering::SeqCst);
		std::thread::sleep(std::time::Duration::from_millis(5));
		Ok(if h == format!("h:{p}") { PasswordVerificationResult::Success } else { PasswordVerificationResult::Failed })
	}
}
type CSignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, Counting>;
fn counting_sign_in(pool: SqlitePool) -> CSignIn {
	let users = UserAccountManager::new(SqlUserAccountStore::new(pool));
	SignInManager::new(users, Counting, browser_app::options())
}

struct Browser { app: Router, cookie: Option<String>, challenge: Option<String>, csrf_token: String, persistent: bool }
impl Browser {
	fn new(app: &Router, address: [u8; 4]) -> Self {
		Self { app: app.clone().layer(MockConnectInfo(SocketAddr::from((address, 4711)))), cookie: None, challenge: None, csrf_token: String::new(), persistent: false }
	}
	async fn call(&mut self, method: &str, path: &str, body: Value) -> (u16, Value) {
		let mut req = Request::builder().method(method).uri(path)
			.header("origin", ORIGIN).header("sec-fetch-site", "same-origin")
			.header("x-csrf-token", &self.csrf_token).header("content-type", "application/json");
		for c in [&self.cookie, &self.challenge].into_iter().flatten() { req = req.header("cookie", c); }
		let req = req.body(Body::from(body.to_string())).unwrap();
		let resp = self.app.clone().oneshot(req).await.unwrap();
		for c in resp.headers().get_all(SET_COOKIE) {
			let c = c.to_str().unwrap();
			let (pair, attrs) = c.split_once(';').unwrap();
			if pair.starts_with("__Host-two-factor=") { self.challenge = (!attrs.contains("Max-Age=0")).then(|| pair.to_owned()); continue; }
			self.persistent = attrs.contains("Max-Age=1209600") || attrs.contains("Max-Age=120960");
			self.cookie = (!attrs.contains("Max-Age=0")).then(|| pair.to_owned());
		}
		let status = resp.status().as_u16();
		let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec();
		let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| String::from_utf8(bytes).unwrap().into());
		(status, body)
	}
	async fn load(&mut self) -> (u16, Value) {
		let (s, me) = self.call("GET", "/me", Value::Null).await;
		if let Some(t) = me["csrf_token"].as_str() { t.clone_into(&mut self.csrf_token); }
		(s, me)
	}
	async fn login(&mut self, password: &str) -> u16 {
		let (s, _) = self.call("POST", "/login", json!({"user_name":"alice","password":password})).await;
		self.load().await; s
	}
	async fn login_stay(&mut self, password: &str) -> u16 {
		let (s, _) = self.call("POST", "/login", json!({"user_name":"alice","password":password,"stay_signed_in":true})).await;
		self.load().await; s
	}
	async fn sessions(&mut self) -> Vec<Value> {
		let (_, s) = self.call("GET", "/sessions", Value::Null).await;
		s.as_array().cloned().unwrap_or_default()
	}
}

async fn make_alice(pool: &SqlitePool) {
	let sign_in = browser_app::sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in.identity_manager().create(&mut alice, "correct horse battery").await.unwrap();
}
fn app(pool: &SqlitePool) -> Router {
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	browser_app::app(browser_app::sign_in(pool.clone()), browsers, keys())
}

/// The answers do not tell a check from a refusal, so the database counts the claimed attempts.
async fn count_attempts(pool: &SqlitePool) {
	sqlx::raw_sql("CREATE TABLE claimed (n INTEGER); CREATE TRIGGER claims AFTER UPDATE OF attempts ON security_tokens WHEN NEW.attempts > OLD.attempts BEGIN INSERT INTO claimed VALUES (1); END").execute(pool).await.unwrap();
}
async fn claimed(pool: &SqlitePool) -> i64 {
	sqlx::query_scalar("SELECT COUNT(*) FROM claimed").fetch_one(pool).await.unwrap()
}

async fn fire(browser: &Browser, path: &str, body: Value) -> (u16, String) {
	let mut one = Browser { app: browser.app.clone(), cookie: browser.cookie.clone(), challenge: None, csrf_token: browser.csrf_token.clone(), persistent: false };
	let (status, body) = one.call("POST", path, body).await;
	(status, body.to_string())
}

async fn stage(pool: &SqlitePool) -> (Browser, Browser, String) {
	let app = app(pool);
	let mut thief = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(thief.login("correct horse battery").await, 204);
	let mut owner = Browser::new(&app, [192, 0, 2, 2]);
	assert_eq!(owner.login("correct horse battery").await, 204);
	let mut target = String::new();
	for session in thief.sessions().await {
		let mut mine = false;
		if session["current"] == true { mine = true; }
		if !mine { target = session["id"].as_str().unwrap().to_owned(); }
	}
	(thief, owner, format!("/sessions/{target}/end"))
}

fn requests(end: &str, i: usize) -> (String, Value) {
	let wrong = format!("wrong {i}");
	match i % 4 {
		0 | 1 => (end.to_owned(), json!({"password": wrong})),
		2 => ("/password/confirm".into(), json!({"password": wrong})),
		_ => ("/email/change".into(), json!({"password": wrong, "email": format!("x{i}@example.com")})),
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn forty_guesses_at_once_over_http() {
	for (round, dropped) in [false, false, false, false, true, true, true, true].into_iter().enumerate() {
		let pool = file_pool().await;
		make_alice(&pool).await;
		let (thief, mut owner, end) = stage(&pool).await;
		count_attempts(&pool).await;
		let mut tasks = tokio::task::JoinSet::new();
		for i in 0..40 {
			let (path, body) = requests(&end, i);
			let one = Browser { app: thief.app.clone(), cookie: thief.cookie.clone(), challenge: None, csrf_token: thief.csrf_token.clone(), persistent: false };
			tasks.spawn(async move {
				let sent = fire(&one, &path, body);
				if dropped {
					let wait = std::time::Duration::from_millis((i as u64 * 7) % 90);
					tokio::time::timeout(wait, sent).await.unwrap_or((0, "dropped".into()))
				} else { sent.await }
			});
		}
		let mut seen = std::collections::BTreeMap::new();
		for answer in tasks.join_all().await { *seen.entry(answer).or_insert(0) += 1; }
		// What is left of the five
		for i in 100..110 {
			let answer = fire(&thief, &end, json!({"password": format!("wrong {i}")})).await;
			*seen.entry(answer).or_insert(0) += 1;
		}
		let checked = claimed(&pool).await;
		println!("RESULT round {round} dropped={dropped}: checked={checked} owner={} thief={} {seen:?}", owner.load().await.0, fire(&thief, "/password/confirm", json!({"password": "correct horse battery"})).await.0);
		assert_eq!(checked, 5);
		assert_eq!(owner.load().await.0, 200);
	}
	// Control: one guess in each of 40 sessions. All are checked, so the count above can see more than 5.
	let pool = file_pool().await;
	make_alice(&pool).await;
	count_attempts(&pool).await;
	let sign_in = browser_app::sign_in(pool.clone());
	let alice = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
	let app = browser_app::app(sign_in.clone(), CookieSessions::new(ORIGIN).unwrap(), keys());
	let mut tasks = tokio::task::JoinSet::new();
	for i in 0..40 {
		let token = sign_in.create_session(&alice).await.unwrap();
		let mut one = Browser::new(&app, [192, 0, 2, 3]);
		one.cookie = Some(format!("__Host-session={}", token.expose()));
		tasks.spawn(async move { fire(&one, "/sessions/x/end", json!({"password": format!("wrong {i}")})).await });
	}
	let mut seen = std::collections::BTreeMap::new();
	for answer in tasks.join_all().await { *seen.entry(answer).or_insert(0) += 1; }
	println!("RESULT control: checked={} {seen:?}", claimed(&pool).await);
}
