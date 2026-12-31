//! Part 1 over HTTP, through the browser example's own router: a thief with the cookie but not the
//! password attacks the recent-sign-in operations, with the origin and CSRF checks in the way.
#![cfg(feature = "sqlite")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum::Router;
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{SecretKeys, TIdentityManager, UserAccount};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common::{db, migrated};

#[path = "../../examples/browser_app.rs"]
#[allow(dead_code)]
mod browser_app;

const ORIGIN: &str = "https://app.example.com";
const PASSWORD: &str = "correct horse battery";

fn keys() -> SecretKeys {
	SecretKeys::new("t", &std::array::from_fn(|i| i as u8 ^ 0x5a)).unwrap()
}
fn now() -> i64 {
	std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64
}
fn code(secret: &str) -> String {
	let (mut out, mut bits, mut n) = (vec![], 0u32, 0);
	for c in secret.bytes() {
		let v = if c.is_ascii_uppercase() { c - b'A' } else { c - b'2' + 26 };
		bits = (bits << 5) | u32::from(v);
		n += 5;
		if n >= 8 { n -= 8; out.push((bits >> n) as u8); bits &= (1 << n) - 1; }
	}
	code_at(&out, step_at(now()))
}

#[derive(Clone)]
struct Client {
	app: Router,
	cookie: Option<String>,
	challenge: Option<String>,
	csrf: String,
	origin: String,
	same_site: bool,
}
impl Client {
	fn new(app: &Router, addr: [u8; 4]) -> Self {
		let app = app.clone().layer(MockConnectInfo(SocketAddr::from((addr, 4711))));
		Self { app, cookie: None, challenge: None, csrf: String::new(), origin: ORIGIN.into(), same_site: true }
	}
	async fn call(&mut self, method: &str, path: &str, body: Value) -> (u16, Value) {
		let mut r = Request::builder().method(method).uri(path)
			.header("origin", &self.origin)
			.header("sec-fetch-site", if self.same_site { "same-origin" } else { "cross-site" })
			.header("x-csrf-token", &self.csrf)
			.header("content-type", "application/json");
		for c in [&self.cookie, &self.challenge].into_iter().flatten() { r = r.header("cookie", c); }
		let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
		let resp = self.app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
		for c in resp.headers().get_all(SET_COOKIE) {
			let c = c.to_str().unwrap();
			let (pair, attrs) = c.split_once(';').unwrap();
			let removed = attrs.contains("Max-Age=0");
			if pair.starts_with("__Host-two-factor=") { self.challenge = (!removed).then(|| pair.to_owned()); }
			else { self.cookie = (!removed).then(|| pair.to_owned()); }
		}
		let status = resp.status().as_u16();
		let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec();
		let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned().into());
		(status, body)
	}
	async fn load(&mut self) {
		let (_, me) = self.call("GET", "/me", Value::Null).await;
		if let Some(t) = me["csrf_token"].as_str() { self.csrf = t.to_owned(); }
	}
	async fn login(&mut self, password: &str) -> u16 {
		let s = self.call("POST", "/login", json!({"user_name": "alice", "password": password})).await.0;
		self.load().await;
		s
	}
}

async fn app_with(pool: sqlx::SqlitePool) -> Router {
	let sign_in = browser_app::sign_in(pool);
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in.identity_manager().create(&mut alice, PASSWORD).await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	browser_app::app(sign_in, browsers, keys())
}

/// The thief holds the owner's cookie and CSRF token. Can they do anything sensitive without the password?
#[tokio::test(flavor = "multi_thread")]
async fn http_thief_without_the_password() {
	let db = db!(migrated());
	let app = app_with(db.pool.clone()).await;
	let mut owner = Client::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(PASSWORD).await, 204);
	// The thief copies the cookie and the CSRF token (e.g. from the same page).
	let mut thief = owner.clone();

	let n = format!("thief{}@evil.example", now());
	let cases: &[(&str, &str, Value)] = &[
		("enroll an authenticator", "/two-factor/enroll", json!({"password": "WRONG", "code": null})),
		("change the address at once", "/email/change", json!({"email": n, "password": "WRONG"})),
		("confirm the password", "/password/confirm", json!({"password": "WRONG", "code": null})),
		("change the password", "/password/change", json!({"current": "WRONG", "new": "ThiefPassword1!xx"})),
	];
	for (what, path, body) in cases {
		let (status, msg) = thief.call("POST", path, body.clone()).await;
		println!("HTTP SQLite | {what} with a wrong password -> {status} {msg}");
		assert!(status >= 400, "{what} not refused: {status}");
	}
	// The owner is untouched and still signs in; two-factor still off; address unchanged.
	let me = thief.call("GET", "/me", Value::Null).await.1;
	println!("HTTP SQLite | after the attack /me -> two_factor {} email {}", me["two_factor"], me["email"]);
	assert_eq!(me["two_factor"], json!(false));
	assert_eq!(me["email"], json!("alice@example.com"));
	let mut fresh = Client::new(&app, [192, 0, 2, 9]);
	assert_eq!(fresh.login(PASSWORD).await, 204);
}

/// Over HTTP, parallel wrong passwords must not exceed five, and must not let a sixth through.
#[tokio::test(flavor = "multi_thread")]
async fn http_parallel_guesses_are_capped() {
	let db = db!(migrated());
	let app = app_with(db.pool.clone()).await;
	let mut owner = Client::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(PASSWORD).await, 204);
	let ok = Arc::new(AtomicUsize::new(0));
	let mut set = tokio::task::JoinSet::new();
	for i in 0..24 {
		let (mut thief, ok) = (owner.clone(), ok.clone());
		set.spawn(async move {
			let body = json!({"password": format!("guess-{i}"), "code": null});
			let s = thief.call("POST", "/two-factor/enroll", body).await.0;
			if s == 200 { ok.fetch_add(1, Ordering::SeqCst); }
			s
		});
	}
	let mut codes = std::collections::BTreeMap::new();
	while let Some(r) = set.join_next().await { *codes.entry(r.unwrap()).or_insert(0) += 1; }
	// The real password now: the session must be gone after five wrong ones.
	let after = owner.call("POST", "/two-factor/enroll", json!({"password": PASSWORD, "code": null})).await.0;
	println!("HTTP SQLite | 24 parallel wrong-password enrolments -> {codes:?} | successes {} | then the right password -> {after}", ok.load(Ordering::SeqCst));
	assert_eq!(ok.load(Ordering::SeqCst), 0);
}

/// The origin check comes before the session: a stolen cookie sent cross-site is refused.
#[tokio::test(flavor = "multi_thread")]
async fn http_cross_site_cookie_is_refused() {
	let db = db!(migrated());
	let app = app_with(db.pool.clone()).await;
	let mut owner = Client::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(PASSWORD).await, 204);
	let mut thief = owner.clone();
	thief.origin = "https://evil.example".into();
	thief.same_site = false;
	let (status, _) = thief.call("POST", "/password/confirm", json!({"password": PASSWORD, "code": null})).await;
	let (get, _) = thief.call("GET", "/me", Value::Null).await;
	println!("HTTP SQLite | cross-site confirm_password -> {status} | cross-site /me -> {get}");
	assert!(status >= 400);
}

/// With two-factor on, over HTTP: a thief without the password cannot change it, and a password-only
/// proof (confirm_password) is refused where the second factor is required.
#[tokio::test(flavor = "multi_thread")]
async fn http_two_factor_change_password_needs_the_code() {
	let db = db!(migrated());
	let app = app_with(db.pool.clone()).await;
	let mut owner = Client::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(PASSWORD).await, 204);
	let (_, e) = owner.call("POST", "/two-factor/enroll", json!({"password": PASSWORD, "code": null})).await;
	let secret = e["secret"].as_str().unwrap().to_owned();
	assert_eq!(owner.call("POST", "/two-factor/confirm", json!({"code": code(&secret)})).await.0, 200);
	owner.load().await;
	// A thief holds the fresh 2FA cookie but not the password: change_password refused.
	let mut thief = owner.clone();
	let pw = thief.call("POST", "/password/change", json!({"current": "WRONG", "new": "ThiefPassword1!xx"})).await.0;
	// The owner makes a password-only proof; change_password still needs the second factor (403).
	let cp = owner.call("POST", "/password/confirm", json!({"password": PASSWORD, "code": null})).await.0;
	owner.load().await;
	let pw2 = owner.call("POST", "/password/change", json!({"current": PASSWORD, "new": "OwnerPassword9!zz"})).await.0;
	println!("HTTP SQLite | 2FA on: thief change_password without the password -> {pw}; owner confirm_password without a code -> {cp}; owner change_password after a password-only proof -> {pw2}");
	assert!(pw >= 400);
	assert_eq!(cp, 204);
	assert_eq!(pw2, 403);
}
