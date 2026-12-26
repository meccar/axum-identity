//! Runs `examples/browser_app.rs` the way a browser does, so that the example stays right.

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{TIdentityManager, UserAccount};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::{db, migrated};

#[allow(dead_code)] // `main` and its server
#[path = "../../examples/browser_app.rs"]
mod browser_app;

const ORIGIN: &str = "https://app.example.com";

/// Keeps the cookie and the CSRF token, like the page.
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
		if let Some(cookie) = response.headers().get(SET_COOKIE) {
			let cookie = cookie.to_str().unwrap();
			let (pair, attributes) = cookie.split_once(';').unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_example_signs_in_works_and_signs_out() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let (first, second) = ("correct horse battery", "another horse battery");
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	let users = sign_in.identity_manager();
	users.create(&mut alice, first).await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let app = browser_app::app(sign_in, browsers);
	let mut laptop = Browser::new(&app, [192, 0, 2, 1]);
	let mut phone = Browser::new(&app, [192, 0, 2, 2]);

	assert_eq!(laptop.load().await.0, 401);
	assert_eq!(laptop.call("GET", "/", Value::Null).await.0, 200);
	assert_eq!(laptop.login("wrong").await, 401);
	assert_eq!(laptop.login(first).await, 204);
	assert_eq!(laptop.load().await.1["user_name"], "alice");
	assert_eq!(phone.login(first).await, 204);

	// The laptop ends the session of the phone.
	let sessions = laptop.sessions().await;
	assert_eq!(sessions.len(), 2);
	let other = sessions.iter().find(|session| session["current"] == false);
	let path = format!("/sessions/{}", other.unwrap()["id"].as_str().unwrap());
	assert_eq!(laptop.call("DELETE", &path, Value::Null).await.0, 204);
	assert_eq!(laptop.call("DELETE", &path, Value::Null).await.0, 404);
	assert_eq!(phone.load().await.0, 401);

	// Without the CSRF token, nothing changes.
	let token = std::mem::take(&mut laptop.csrf_token);
	assert_eq!(laptop.call("POST", "/logout", Value::Null).await.0, 403);
	laptop.csrf_token = token;

	// A new password ends the other session, and this one goes on with a new cookie.
	assert_eq!(phone.login(first).await, 204);
	let old = laptop.cookie.clone();
	let change = json!({"current": first, "new": second});
	assert_eq!(laptop.call("POST", "/password/change", change).await.0, 204);
	assert_ne!(laptop.cookie, old);
	assert_eq!(laptop.load().await.0, 200);
	assert_eq!(phone.load().await.0, 401);

	let email = json!({"email": "new@example.com"});
	assert_eq!(
		laptop.call("POST", "/email/change", email.clone()).await.0,
		204
	);
	assert_eq!(laptop.load().await.1["email"], "new@example.com");
	sqlx::query("UPDATE security_tokens SET authenticated_at = 0")
		.execute(&db.pool)
		.await
		.unwrap();
	assert_eq!(
		laptop.call("POST", "/email/change", email.clone()).await.0,
		403
	);
	let password = json!({"password": second});
	assert_eq!(
		laptop.call("POST", "/password/confirm", password).await.0,
		204
	);
	laptop.load().await;
	assert_eq!(laptop.call("POST", "/email/change", email).await.0, 204);
	laptop.load().await;

	// The browser goes back to the old cookie, but the server does not.
	let cookie = laptop.cookie.clone();
	assert_eq!(laptop.call("POST", "/logout", Value::Null).await.0, 204);
	assert_eq!(laptop.cookie, None);
	laptop.cookie = cookie;
	assert_eq!(laptop.load().await.0, 401);

	// Limited by name and address, also with the right password, but not from elsewhere.
	let mut guesser = Browser::new(&app, [192, 0, 2, 3]);
	let nobody = json!({"user_name": "nobody", "password": "x"});
	for i in 0..12 {
		let (status, _) = guesser.call("POST", "/login", nobody.clone()).await;
		assert_eq!(status, if i < 10 { 401 } else { 429 }, "{i}");
	}
	assert_eq!(phone.login(second).await, 204);
}
