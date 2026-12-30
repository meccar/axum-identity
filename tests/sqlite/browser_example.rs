//! Runs `examples/browser_app.rs` the way a browser does, so that the example stays right.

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
use tower::ServiceExt;

use crate::common::{db, migrated};

#[allow(dead_code)] // `main` and its server
#[path = "../../examples/browser_app.rs"]
mod browser_app;

const ORIGIN: &str = "https://app.example.com";

fn keys() -> SecretKeys {
	let key = std::array::from_fn(|i| i.to_le_bytes()[0]);
	SecretKeys::new("test", &key).unwrap()
}

/// The code that an app shows now, for a secret in Base32.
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

/// Keeps the cookies and the CSRF token, like the page.
struct Browser {
	app: Router,
	cookie: Option<String>,
	/// The cookie between the password and the code.
	challenge: Option<String>,
	csrf_token: String,
	/// Whether the browser keeps the cookie when it is closed.
	stays: bool,
}

impl Browser {
	fn new(app: &Router, address: [u8; 4]) -> Self {
		let address = SocketAddr::from((address, 4711));
		Self {
			app: app.clone().layer(MockConnectInfo(address)),
			cookie: None,
			challenge: None,
			csrf_token: String::new(),
			stays: false,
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
			self.stays = attributes.contains("Max-Age=1209600");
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
	let app = browser_app::app(sign_in, browsers, keys());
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

	let email = json!({"email": "new@example.com", "password": second});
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

	// Someone who tries addresses is stopped.
	for i in 0..10 {
		let email = json!({"email": format!("{i}@example.com"), "password": second});
		let (status, _) = laptop.call("POST", "/email/change", email).await;
		assert_eq!(status, if i < 7 { 204 } else { 429 }, "{i}");
		laptop.load().await;
	}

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

#[tokio::test(flavor = "multi_thread")]
async fn who_wants_to_stay_signed_in_does_so_after_a_new_token_too() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let password = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, password).await.unwrap();
	let app = browser_app::app(sign_in, CookieSessions::new(ORIGIN).unwrap(), keys());
	for stay in [true, false] {
		let mut browser = Browser::new(&app, [192, 0, 2, 1]);
		let login = json!({"user_name": "alice", "password": password, "stay_signed_in": stay});
		assert_eq!(browser.call("POST", "/login", login).await.0, 204);
		assert_eq!(browser.stays, stay);
		let old = browser.cookie.clone();
		let confirm = json!({"password": password});
		let (status, _) = browser.call("POST", "/password/confirm", confirm).await;
		assert_eq!(status, 204);
		assert_ne!(browser.cookie, old);
		assert_eq!(browser.stays, stay);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_can_be_set_up_used_and_turned_off() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let password = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, password).await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let app = browser_app::app(sign_in, browsers, keys());
	let mut laptop = Browser::new(&app, [192, 0, 2, 1]);
	let mut phone = Browser::new(&app, [192, 0, 2, 2]);
	let next_code = async || {
		sqlx::raw_sql("UPDATE user_totp SET last_used_step = NULL")
			.execute(&db.pool)
			.await
			.unwrap();
	};
	assert_eq!(laptop.login(password).await, 204);
	assert_eq!(phone.login(password).await, 204);

	let none = json!({"password": password, "code": null});
	let (status, enrollment) = laptop
		.call("POST", "/two-factor/enroll", none.clone())
		.await;
	assert_eq!(status, 200);
	let secret = enrollment["secret"].as_str().unwrap();
	assert!(enrollment["link"].as_str().unwrap().contains(secret));
	let first = json!({"code": code(secret)});
	let (status, codes) = laptop.call("POST", "/two-factor/confirm", first).await;
	assert_eq!((status, codes.as_array().unwrap().len()), (200, 10));
	let (status, me) = laptop.load().await;
	assert_eq!((status, &me["two_factor"]), (200, &json!(true)));
	assert_eq!(phone.load().await.0, 401);

	// The password alone gives no session.
	assert_eq!(phone.login(password).await, 202);
	assert_eq!(phone.load().await.0, 401);
	assert_eq!(
		phone
			.call("POST", "/login/code", json!({"code": "1"}))
			.await
			.0,
		401
	);
	next_code().await;
	let input = json!({"code": code(secret), "stay_signed_in": true});
	let challenge = phone.challenge.take();
	assert_eq!(
		phone.call("POST", "/login/code", input.clone()).await.0,
		401
	);
	phone.challenge = challenge;
	assert_eq!(phone.call("POST", "/login/code", input).await.0, 204);
	assert!(phone.stays && phone.challenge.is_none());
	assert_eq!(phone.load().await.0, 200);

	// Another device takes a code, and so does turning two-factor off.
	assert_eq!(phone.call("POST", "/two-factor/enroll", none).await.0, 403);
	let wrong = json!({"code": "1"});
	assert_eq!(
		phone.call("POST", "/two-factor/disable", wrong).await.0,
		401
	);
	next_code().await;
	let input = json!({"code": code(secret)});
	let (status, codes) = phone
		.call("POST", "/two-factor/recovery-codes", input)
		.await;
	assert_eq!(status, 200);
	next_code().await;
	let proof = json!({"password": password, "code": code(secret)});
	assert_eq!(phone.call("POST", "/password/confirm", proof).await.0, 204);
	phone.load().await;
	let recovery = json!({"code": codes[0]});
	assert_eq!(
		phone.call("POST", "/two-factor/disable", recovery).await.0,
		204
	);
	assert!(phone.stays);
	assert_eq!(phone.load().await.1["two_factor"], false);
	assert_eq!(laptop.load().await.0, 401);
	assert_eq!(laptop.login(password).await, 204);
}

/// RT-206: the database fails after the change was stored. The answer must still carry the new
/// cookie, and the recovery codes, which nobody sees again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_database_does_not_cost_the_session_or_the_recovery_codes() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let (first, second) = ("correct horse battery", "another horse battery");
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, first).await.unwrap();
	let app = browser_app::app(sign_in, CookieSessions::new(ORIGIN).unwrap(), keys());
	// Runs once the change is stored: from then on, the start of a session cannot be read.
	let break_after = async |column: &str| {
		let sql = format!(
			"DROP TRIGGER IF EXISTS failure; CREATE TRIGGER failure AFTER UPDATE OF {column} \
			 ON user_accounts BEGIN UPDATE security_tokens SET created_at = 'unreadable'; END"
		);
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
	};
	let repair = async || {
		sqlx::raw_sql("DROP TRIGGER failure; UPDATE security_tokens SET created_at = 1")
			.execute(&db.pool)
			.await
			.unwrap();
	};
	let mut browser = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(browser.login(first).await, 204);

	break_after("password_hash").await;
	let change = json!({"current": first, "new": second});
	let (status, _) = browser.call("POST", "/password/change", change).await;
	assert_eq!(status, 204);
	repair().await;
	assert_eq!(browser.load().await.0, 200);

	let none = json!({"password": second, "code": null});
	let (status, enrollment) = browser.call("POST", "/two-factor/enroll", none).await;
	assert_eq!(status, 200);
	break_after("two_factor_enabled").await;
	let code = json!({"code": code(enrollment["secret"].as_str().unwrap())});
	let (status, codes) = browser.call("POST", "/two-factor/confirm", code).await;
	assert_eq!(status, 200);
	assert_eq!(codes.as_array().unwrap().len(), 10);
	repair().await;
	assert_eq!(browser.load().await.0, 200);
}

/// RT-201, in the order in which the page asks.
#[tokio::test]
async fn a_new_password_takes_a_code_with_two_factor_on() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let (old, new) = ("correct horse battery", "another horse battery");
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, old).await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let app = browser_app::app(sign_in, browsers, keys());
	let mut browser = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(browser.login(old).await, 204);
	let none = json!({"password": old, "code": null});
	let (_, enrollment) = browser.call("POST", "/two-factor/enroll", none).await;
	let secret = enrollment["secret"].as_str().unwrap();
	let first = json!({"code": code(secret)});
	let confirmed = browser.call("POST", "/two-factor/confirm", first).await;
	assert_eq!(confirmed.0, 200);
	browser.load().await;

	let change = json!({"current": old, "new": new});
	let proof = json!({"password": old});
	assert_eq!(
		browser.call("POST", "/password/confirm", proof).await.0,
		204
	);
	browser.load().await;
	let refused = browser
		.call("POST", "/password/change", change.clone())
		.await;
	assert_eq!(refused.0, 403);
	sqlx::raw_sql("UPDATE user_totp SET last_used_step = NULL")
		.execute(&db.pool)
		.await
		.unwrap();
	let proof = json!({"password": old, "code": code(secret)});
	assert_eq!(
		browser.call("POST", "/password/confirm", proof).await.0,
		204
	);
	browser.load().await;
	assert_eq!(
		browser.call("POST", "/password/change", change).await.0,
		204
	);
	assert_eq!(browser.load().await.0, 200);
	assert_eq!(browser.login(new).await, 202);
}

/// RT-606: someone has the cookie and the password, and gives the session a new token before the owner
/// signs out.
#[tokio::test]
async fn signing_out_with_an_outdated_token_is_not_called_a_success() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let password = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, password).await.unwrap();
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	let app = browser_app::app(sign_in, browsers, keys());
	let mut owner = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(owner.login(password).await, 204);
	let mut thief = Browser::new(&app, [192, 0, 2, 9]);
	thief.cookie.clone_from(&owner.cookie);
	thief.load().await;
	let proof = json!({"password": password});
	assert_eq!(thief.call("POST", "/password/confirm", proof).await.0, 204);

	let (status, message) = owner.call("POST", "/logout", Value::Null).await;
	assert_eq!(status, 401);
	assert!(message.as_str().unwrap().contains("look at your sessions"));
	assert_eq!(owner.cookie, None);
	assert_eq!(thief.load().await.0, 200);
	// What the message says helps.
	assert_eq!(owner.login(password).await, 204);
	let sessions = owner.sessions().await;
	let other = sessions.iter().find(|session| session["current"] == false);
	let path = format!("/sessions/{}", other.unwrap()["id"].as_str().unwrap());
	assert_eq!(owner.call("DELETE", &path, Value::Null).await.0, 204);
	assert_eq!(thief.load().await.0, 401);
	assert_eq!(owner.call("POST", "/logout", Value::Null).await.0, 204);
}

/// RT-651: whoever else is at the same address, or a foreign site, cannot use up the limits.
#[tokio::test]
async fn strangers_do_not_stop_a_new_password_or_address() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let password = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, password).await.unwrap();
	let app = browser_app::app(sign_in, CookieSessions::new(ORIGIN).unwrap(), keys());
	let mut browser = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(browser.login(password).await, 204);
	let mut stranger = Browser::new(&app, [192, 0, 2, 1]);
	let email = json!({"email": "new@example.com", "password": password});
	let change = json!({"current": password, "new": password});
	for _ in 0..70 {
		for (path, body) in [("/password/change", &change), ("/email/change", &email)] {
			assert_eq!(stranger.call("POST", path, body.clone()).await.0, 401);
		}
	}
	assert_eq!(browser.call("POST", "/email/change", email).await.0, 204);
	// The user's own limit does stop someone who goes on and on.
	for i in 0..12 {
		let (status, _) = browser
			.call("POST", "/password/change", change.clone())
			.await;
		assert_eq!(status, if i < 10 { 204 } else { 429 }, "{i}");
	}
}

/// RT-720: someone with a stolen session, but without the password, sends new passwords that are
/// refused. That must not use up the attempts of the owner, who signs in again.
#[tokio::test]
async fn a_stolen_session_does_not_use_up_the_password_changes_of_the_owner() {
	let db = db!(migrated());
	let sign_in = browser_app::sign_in(db.pool.clone());
	let password = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, password).await.unwrap();
	let app = browser_app::app(sign_in, CookieSessions::new(ORIGIN).unwrap(), keys());
	let mut thief = Browser::new(&app, [192, 0, 2, 1]);
	assert_eq!(thief.login(password).await, 204);
	let refused = json!({"current": "unknown", "new": ""});
	let mut last = 0;
	for _ in 0..12 {
		last = thief
			.call("POST", "/password/change", refused.clone())
			.await
			.0;
	}
	assert_eq!(last, 429);
	let mut owner = Browser::new(&app, [192, 0, 2, 2]);
	assert_eq!(owner.login(password).await, 204);
	let change = json!({"current": password, "new": "another good password"});
	assert_eq!(owner.call("POST", "/password/change", change).await.0, 204);
}
