//! Question 3 (RT-A10-2): in the browser example, can a thief keep ending the owner's new sessions?
use std::net::SocketAddr;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{SecretKeys, TIdentityManager, UserAccount};
use serde_json::{Value, json};
use sqlx::Pool;
use tower::ServiceExt;

use crate::backend::Db;
use crate::common::{db, migrated};
use crate::browser_app;
use crate::kit::name;

const ORIGIN: &str = "https://app.example.com";

fn keys() -> SecretKeys {
	SecretKeys::new("test", &std::array::from_fn(|i| i as u8)).unwrap()
}

struct Browser {
	app: Router,
	cookie: Option<String>,
	csrf_token: String,
}

impl Browser {
	fn new(app: &Router, address: [u8; 4]) -> Self {
		let address = SocketAddr::from((address, 4711));
		Self {
			app: app.clone().layer(MockConnectInfo(address)),
			cookie: None,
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
		if let Some(cookie) = &self.cookie {
			request = request.header("cookie", cookie);
		}
		let request = request.body(Body::from(body.to_string())).unwrap();
		let response = self.app.clone().oneshot(request).await.unwrap();
		for cookie in response.headers().get_all(SET_COOKIE) {
			let cookie = cookie.to_str().unwrap();
			let (pair, attributes) = cookie.split_once(';').unwrap();
			if pair.starts_with("__Host-two-factor=") {
				continue;
			}
			let removed = attributes.contains("Max-Age=0");
			self.cookie = (!removed).then(|| pair.to_owned());
		}
		let status = response.status().as_u16();
		let bytes = axum::body::to_bytes(response.into_body(), 65536).await.unwrap().to_vec();
		let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| String::from_utf8(bytes).unwrap().into());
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
		let body = json!({"user_name": "alice", "password": password, "stay_signed_in": true});
		let status = self.call("POST", "/login", body).await.0;
		self.load().await;
		status
	}

	async fn sessions(&mut self) -> Vec<Value> {
		let (_, s) = self.call("GET", "/sessions", Value::Null).await;
		s.as_array().cloned().unwrap_or_default()
	}
}

async fn make(pool: &Pool<Db>) -> Router {
	let sign_in = browser_app::sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in.identity_manager().create(&mut alice, "correct horse battery").await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	browser_app::app(sign_in, browsers, keys())
}

/// C1. The thief holds one stolen cookie and ends every session of the owner that is not its own.
#[tokio::test(flavor = "multi_thread")]
async fn q3_c1_thief_evicts_the_owner() {
	let db = db!(migrated());
	let app = make(&db.pool).await;
	let mut thief = Browser::new(&app, [203, 0, 113, 9]);
	assert_eq!(thief.login("correct horse battery").await, 204);
	let thief_id = thief.sessions().await.into_iter().find(|s| s["current"] == json!(true)).unwrap()["id"].as_str().unwrap().to_owned();

	// The owner tries, again and again, to get a session the thief does not control and sign in.
	let mut evicted = 0;
	let mut owner_held = false;
	let rounds = 40;
	for round in 0..rounds {
		let mut owner = Browser::new(&app, [198, 51, 100, (round % 200) as u8]);
		assert_eq!(owner.login("correct horse battery").await, 204, "owner cannot even sign in");
		// The thief, polling, finds the new session and ends it.
		let mut ended_this = false;
		for s in thief.sessions().await {
			let id = s["id"].as_str().unwrap();
			if id != thief_id {
				let (status, _) = thief.call("DELETE", &format!("/sessions/{id}"), Value::Null).await;
				ended_this |= status == 204;
			}
		}
		evicted += usize::from(ended_this);
		// Is the owner's just-made session still alive the next moment?
		if owner.load().await.0 == 200 {
			owner_held = true;
		}
	}
	// Nothing in the example rate-limits /sessions or DELETE /sessions/{id}: the thief never tires.
	let (status, _) = thief.load().await;
	println!("RESULT [{}] C1 RT-A10-2: rounds={rounds} owner_sessions_ended_by_thief={evicted} any_owner_session_survived_one_step={owner_held} thief_still_authenticated={}", name(), status == 200);

	// What stops it: the owner changes the password. That rotates the stamp and kills the thief's cookie.
	let mut owner = Browser::new(&app, [198, 51, 100, 250]);
	owner.login("correct horse battery").await;
	let changed = owner.call("POST", "/password/change", json!({"current": "correct horse battery", "new": "another horse battery!A1"})).await.0;
	let thief_after = thief.load().await.0;
	println!("RESULT [{}] C1 remedy: owner_change_password_status={changed} thief_authenticated_after={} (401 means the thief is out)", name(), thief_after == 200);
	assert_eq!(changed, 204);
	assert_eq!(thief_after, 401, "password change must evict the thief");
}

/// C2. How long the thief can keep it up with one cookie: it never needs a fresh proof and is not
/// limited, so it lasts for the whole session lifetime. Measured as the number of DELETEs it can send.
#[tokio::test(flavor = "multi_thread")]
async fn q3_c2_no_limit_and_no_proof_needed() {
	let db = db!(migrated());
	let app = make(&db.pool).await;
	let mut thief = Browser::new(&app, [203, 0, 113, 9]);
	thief.login("correct horse battery").await;
	let mut owner = Browser::new(&app, [198, 51, 100, 1]);
	owner.login("correct horse battery").await;
	let owner_id = owner.sessions().await.into_iter().find(|s| s["current"] == json!(true)).unwrap()["id"].as_str().unwrap().to_owned();
	let begun = Instant::now();
	let mut deletes_accepted = 0;
	let mut throttled = 0;
	for _ in 0..600 {
		let (status, _) = thief.call("DELETE", &format!("/sessions/{owner_id}"), Value::Null).await;
		match status {
			204 | 404 => deletes_accepted += 1,
			429 => throttled += 1,
			_ => {}
		}
	}
	println!("RESULT [{}] C2: deletes_sent=600 accepted_or_notfound={deletes_accepted} rate_limited_429={throttled} over={:?} — the owner's first session died on delete #1; the rest are 404", name(), begun.elapsed());
	// A proof is never asked for: the thief did all this with only the cookie and its own CSRF token.
	let (me, _) = thief.call("GET", "/me", Value::Null).await;
	println!("RESULT [{}] C2: thief still only holds the cookie, /me={me}; DELETE /sessions and GET /sessions have no rate limit and no fresh-proof gate", name());
	assert_eq!(throttled, 0, "if this ever throttles, the example gained a limit");
}
