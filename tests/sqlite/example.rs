//! Runs `examples/axum_auth.rs` from registration to sign-out, so that the example stays right.

use std::sync::Mutex;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::SqlUserRoleStore;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::{Role, UserRole};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::{db, migrated};

#[allow(dead_code)] // `main` and its server
#[path = "../../examples/axum_auth.rs"]
mod axum_auth;

/// Whether it is about a reset, the address and the token.
type SentMail = (bool, String, String);

static MAIL: Mutex<Vec<SentMail>> = Mutex::new(Vec::new());

async fn call(
	app: &Router,
	method: &str,
	path: &str,
	token: Option<&str>,
	body: Value,
) -> (u16, Value) {
	let mut request = Request::builder()
		.method(method)
		.uri(path)
		.header("content-type", "application/json");
	if let Some(token) = token {
		request = request.header("authorization", format!("Bearer {token}"));
	}
	let request = request.body(Body::from(body.to_string())).unwrap();
	let response = app.clone().oneshot(request).await.unwrap();
	let status = response.status().as_u16();
	let bytes = axum::body::to_bytes(response.into_body(), 4096)
		.await
		.unwrap();
	let body = serde_json::from_slice(&bytes)
		.unwrap_or_else(|_| String::from_utf8(bytes.to_vec()).unwrap().into());
	(status, body)
}

async fn login(app: &Router, password: &str) -> (u16, Value) {
	let body = json!({"user_name": "alice", "password": password});
	call(app, "POST", "/login", None, body).await
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one story, from registration to sign-out
async fn the_axum_example_works_and_refuses_what_it_should() {
	let db = db!(migrated());
	let app = axum_auth::app(db.pool.clone(), |address, mail| {
		let (reset, token) = match mail {
			axum_auth::Mail::ConfirmAddress(_, token) => (false, token),
			axum_auth::Mail::ResetPassword(_, token) => (true, token),
		};
		let mail = (reset, address.to_owned(), token.expose().to_owned());
		MAIL.lock().unwrap().push(mail);
	});
	let (first, second, third) = (
		"correct horse battery",
		"another horse battery",
		"the third horse battery",
	);
	let registration = json!({
		"user_name": "alice", "email": "alice@example.com", "password": first,
		// Not fields a caller may set, so they are ignored.
		"id": "chosen", "email_confirmed": true,
	});
	let (status, alice) = call(&app, "POST", "/register", None, registration.clone()).await;
	assert_eq!(status, 201);
	assert_eq!(alice["email_confirmed"], false);
	assert_ne!(alice["id"], "chosen");
	assert!(!alice.to_string().contains("argon2"));
	assert!(alice.get("password_hash").is_none());
	assert_eq!(
		call(&app, "POST", "/register", None, registration).await.0,
		409
	);

	// Only the token that was sent to the address confirms it, and only once.
	let mail = std::mem::take(&mut *MAIL.lock().unwrap());
	assert_eq!(mail.len(), 1);
	assert!(!mail[0].0);
	assert_eq!(mail[0].1, "alice@example.com");
	let id = alice["id"].as_str().unwrap();
	let confirm = |user: &str, token: &str| {
		let body = json!({"user_id": user, "token": token});
		let app = app.clone();
		async move { call(&app, "POST", "/email/confirm", None, body).await }
	};
	let refused = (401, "invalid credentials".into());
	assert_eq!(confirm(id, "wrong").await, refused);
	assert_eq!(confirm("nobody", &mail[0].2).await, refused);
	assert_eq!(confirm(id, &mail[0].2).await.0, 204);
	assert_eq!(confirm(id, &mail[0].2).await, refused);

	assert_eq!(login(&app, "wrong").await, (401, "sign-in failed".into()));
	let (status, session) = login(&app, first).await;
	assert_eq!(status, 200);
	let token = session["token"].as_str().unwrap();
	let (status, me) = call(&app, "GET", "/me", Some(token), Value::Null).await;
	assert_eq!((status, &me["id"]), (200, &alice["id"]));
	assert_eq!(me["email_confirmed"], true);
	for wrong in [None, Some("alice"), Some(id)] {
		assert_eq!(call(&app, "GET", "/me", wrong, Value::Null).await.0, 401);
	}

	let own = format!("/users/{id}/notes");
	assert_eq!(
		call(&app, "GET", &own, Some(token), Value::Null).await.0,
		200
	);
	let other = call(&app, "GET", "/users/bob/notes", Some(token), Value::Null).await;
	assert_eq!(other.0, 403);
	assert_eq!(
		call(&app, "GET", "/admin", Some(token), Value::Null)
			.await
			.0,
		403
	);
	let role = Role::<String>::create("admin");
	SqlRoleStore::new(db.pool.clone())
		.create(&role)
		.await
		.unwrap();
	SqlUserRoleStore::new(db.pool.clone())
		.create(&UserRole::create(id.to_owned(), role.id))
		.await
		.unwrap();
	assert_eq!(
		call(&app, "GET", "/admin", Some(token), Value::Null)
			.await
			.0,
		200
	);

	// Changing the password ends the old session and starts a new one, even while someone else's
	// wrong guesses keep the account locked.
	for _ in 0..5 {
		assert_eq!(login(&app, "wrong").await.0, 401);
	}
	// A locked account, a wrong password and an unknown user all get the same answer.
	let refused = (401, "sign-in failed".into());
	assert_eq!(login(&app, first).await, refused);
	let unknown = json!({"user_name": "nobody", "password": first});
	assert_eq!(call(&app, "POST", "/login", None, unknown).await, refused);
	let change = json!({"current": first, "new": second});
	let (status, session) = call(&app, "POST", "/password/change", Some(token), change).await;
	assert_eq!(status, 200);
	assert_eq!(
		call(&app, "GET", "/me", Some(token), Value::Null).await.0,
		401
	);
	let token = session["token"].as_str().unwrap();
	assert_eq!(
		call(&app, "GET", "/me", Some(token), Value::Null).await.0,
		200
	);

	// Known and unknown addresses get the same answer, but only a known one gets mail.
	for email in ["nobody@example.com", "ALICE@example.com"] {
		let body = json!({"email": email});
		let answer = call(&app, "POST", "/password/forgot", None, body).await;
		assert_eq!(answer, (202, "".into()));
	}
	for _ in 0..200 {
		if !MAIL.lock().unwrap().is_empty() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	let mail = MAIL.lock().unwrap().clone();
	assert_eq!(mail.len(), 1);
	assert!(mail[0].0);
	assert_eq!(mail[0].1, "alice@example.com");
	let reset = |user: &str, token: &str| {
		let body = json!({"user_id": user, "token": token, "password": third});
		let app = app.clone();
		async move { call(&app, "POST", "/password/reset", None, body).await }
	};
	let refused = (401, "invalid credentials".into());
	assert_eq!(reset(id, "wrong").await, refused);
	assert_eq!(reset("nobody", &mail[0].2).await, refused);
	assert_eq!(reset(id, &mail[0].2).await.0, 204);
	assert_eq!(reset(id, &mail[0].2).await, refused);
	assert_eq!(
		call(&app, "GET", "/me", Some(token), Value::Null).await.0,
		401
	);
	assert_eq!(login(&app, second).await.0, 401);

	sqlx::query("UPDATE user_accounts SET auto_lockout_end = NULL")
		.execute(&db.pool)
		.await
		.unwrap();
	let (_, session) = login(&app, third).await;
	let token = session["token"].as_str().unwrap();
	assert_eq!(
		call(&app, "POST", "/logout", Some(token), Value::Null)
			.await
			.0,
		204
	);
	assert_eq!(
		call(&app, "GET", "/me", Some(token), Value::Null).await.0,
		401
	);
	// Again: nothing is ended, and that is not reported as a success.
	let again = call(&app, "POST", "/logout", Some(token), Value::Null).await;
	assert_eq!(again.0, 401);
	// By now a mail to the unknown address would have been sent as well.
	assert_eq!(MAIL.lock().unwrap().len(), 1);
}
