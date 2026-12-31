#![cfg(all(feature = "sqlite", feature = "web", feature = "mfa"))]
//! Red-team A10, Promise 1 at the REAL HTTP layer — now a REGRESSION proof of the fix.
//!
//! Drives the shipped reference router `examples/browser_app.rs::app` end to end (cookie + CSRF +
//! Origin), as an attacker who holds ONLY the owner's fresh session cookie and never the password.
//!
//! BEFORE the fix, the thief could POST /two-factor/enroll + /two-factor/confirm with just the cookie
//! and CSRF token, enrol two-factor and lock the owner out. That pre-fix HTTP takeover, with captured
//! output, is recorded in REDTEAM_A10_REPORT.md.
//!
//! AFTER the fix, /two-factor/enroll requires the password in the body. This test asserts the thief's
//! enrolment is refused through the public routes and the owner keeps control.
//!
//! Run: CARGO_NET_OFFLINE=true cargo test --all-features --test redteam_http_takeover -- --nocapture
#![allow(clippy::all, clippy::pedantic)]

// Pull the actual example in as a module, so we attack the code that ships.
#[allow(dead_code)] // the example's main and server helpers are unused here
#[path = "../examples/browser_app.rs"]
mod browser_app;

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{SecretKeys, TIdentityManager, UserAccount};
use sqlx::SqlitePool;
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:3000";
const PW: &str = "correct horse battery";

/// A request from a "browser": same-origin, carrying the cookie and (for writes) the CSRF token.
fn req(method: &str, path: &str, cookie: &str, csrf: &str, body: Option<&str>) -> Request<Body> {
	let mut b = Request::builder()
		.method(method)
		.uri(path)
		.header(header::ORIGIN, ORIGIN)
		.header("sec-fetch-site", "same-origin")
		.header(header::COOKIE, cookie);
	if !csrf.is_empty() {
		b = b.header("x-csrf-token", csrf);
	}
	match body {
		Some(j) => b
			.header(header::CONTENT_TYPE, "application/json")
			.body(Body::from(j.to_owned()))
			.unwrap(),
		None => b.body(Body::empty()).unwrap(),
	}
}

async fn call(app: &Router, r: Request<Body>) -> (StatusCode, Vec<String>, String) {
	let res = app.clone().oneshot(r).await.unwrap();
	let status = res.status();
	let cookies: Vec<String> = res
		.headers()
		.get_all(header::SET_COOKIE)
		.iter()
		.map(|v| v.to_str().unwrap().to_owned())
		.collect();
	let body = axum::body::to_bytes(res.into_body(), usize::MAX)
		.await
		.unwrap();
	(status, cookies, String::from_utf8_lossy(&body).to_string())
}

/// `name=value` from a Set-Cookie line, as a browser would echo it back in the Cookie header.
fn cookie_pair(set_cookie: &str) -> String {
	set_cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stolen_cookie_cannot_enrol_2fa_over_http() {
	// Build the shipped router exactly as the example's main() does (minus TLS, localhost dev cookie).
	let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	let sign_in = browser_app::sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in
		.identity_manager()
		.create(&mut alice, PW)
		.await
		.unwrap();

	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let cookie = browsers.cookie().clone().insecure_for_local_development();
	let keys = SecretKeys::new("example", &SecretKeys::generate_key()).unwrap();
	let app = browser_app::app(sign_in.clone(), browsers.with_cookie(cookie).unwrap(), keys)
		.layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4711))));

	// ---- Owner signs in over HTTP. The thief captures the Set-Cookie (e.g. XSS, proxy log). ----
	let login = req(
		"POST",
		"/login",
		"",
		"",
		Some(r#"{"user_name":"alice","password":"correct horse battery"}"#),
	);
	let (st, set, _) = call(&app, login).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "owner login failed");
	let owner_cookie = cookie_pair(
		set.iter()
			.find(|c| c.starts_with("session="))
			.expect("session cookie"),
	);
	// The thief now holds ONLY `owner_cookie`. No password.

	// ---- Thief fetches their own CSRF token for the stolen cookie via GET /me. ----
	let (st, _, body) = call(&app, req("GET", "/me", &owner_cookie, "", None)).await;
	assert_eq!(st, StatusCode::OK);
	let me: serde_json::Value = serde_json::from_str(&body).unwrap();
	assert_eq!(
		me["two_factor"],
		serde_json::json!(false),
		"account starts without 2FA"
	);
	let csrf = me["csrf_token"].as_str().unwrap().to_owned();

	// ---- ATTACK 1: enrol with just the cookie + CSRF, no password → refused (body lacks password). ----
	let (st, _, _) = call(
		&app,
		req(
			"POST",
			"/two-factor/enroll",
			&owner_cookie,
			&csrf,
			Some("{}"),
		),
	)
	.await;
	assert_ne!(
		st,
		StatusCode::OK,
		"enroll must not succeed without the password"
	);
	assert!(
		st == StatusCode::UNPROCESSABLE_ENTITY || st == StatusCode::BAD_REQUEST,
		"enroll with no password field is rejected before any state change, got {st}"
	);

	// ---- ATTACK 2: enrol with a GUESSED password → 401, and it does not lock the owner out. ----
	let guess = r#"{"password":"a password the thief does not know"}"#;
	let (st, _, _) = call(
		&app,
		req(
			"POST",
			"/two-factor/enroll",
			&owner_cookie,
			&csrf,
			Some(guess),
		),
	)
	.await;
	assert_eq!(st, StatusCode::UNAUTHORIZED, "guessed password is refused");

	// ---- CONSEQUENCES: the owner is untouched. Two-factor is still off and the session still works. ----
	let (st, _, body) = call(&app, req("GET", "/me", &owner_cookie, &csrf, None)).await;
	assert_eq!(st, StatusCode::OK, "owner's session survived the attack");
	let me: serde_json::Value = serde_json::from_str(&body).unwrap();
	assert_eq!(
		me["two_factor"],
		serde_json::json!(false),
		"two-factor must still be off"
	);

	// The owner, who DOES know the password, can still enrol from the same session.
	let ok = r#"{"password":"correct horse battery"}"#;
	let (st, _, body) = call(
		&app,
		req("POST", "/two-factor/enroll", &owner_cookie, &csrf, Some(ok)),
	)
	.await;
	assert_eq!(
		st,
		StatusCode::OK,
		"owner with the password can enrol: {body}"
	);

	println!(
		"HTTP TAKEOVER BLOCKED: /two-factor/enroll now needs the password; a stolen cookie alone is \
		 refused (422 then 401), two-factor stays off, and the owner keeps control."
	);
}
