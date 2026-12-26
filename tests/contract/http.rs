//! Protected Axum routes: who gets in, and with which status.

use axum::body::Body;
use axum::extract::Path;
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};
use axum::{Router, extract::State};
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::infra::stores::{SqlUserClaimStore, SqlUserRoleStore};
use axum_identity::web::auth::{AuthenticatedUser, BearerToken, authenticate, authorize};
use axum_identity::{Policy, Role, TIdentityManager, UserAccount, UserClaim, UserRole};
use tower::ServiceExt;

use crate::common::{OTHER_PASSWORD, PASSWORD, SignIn, TestDb, db, migrated, sign_in};

async fn me(AuthenticatedUser(user): AuthenticatedUser) -> String {
	user.id().clone()
}

async fn greet(user: Option<AuthenticatedUser>) -> String {
	user.map_or("nobody".into(), |AuthenticatedUser(user)| user.id().clone())
}

async fn document(
	AuthenticatedUser(user): AuthenticatedUser,
	Path(owner): Path<String>,
) -> StatusCode {
	if user.id() == &owner {
		StatusCode::OK
	} else {
		StatusCode::FORBIDDEN
	}
}

async fn sign_out(State(sign_in): State<SignIn>, BearerToken(token): BearerToken) -> StatusCode {
	sign_in.revoke_session(token.expose()).await.unwrap();
	StatusCode::NO_CONTENT
}

async fn headers(headers: HeaderMap) -> String {
	format!("{headers:?}")
}

async fn wrong_id_type(_: AuthenticatedUser<crate::common::UserId>) {}

fn guarded(path: &str, policy: Policy<String>) -> Router<SignIn> {
	Router::new()
		.route(path, get(|| async { "secret" }))
		.route_layer(from_fn_with_state(policy, authorize::<String>))
}

fn routes() -> Router<SignIn> {
	let it_admin = Policy::role("admin").and(Policy::claim("department", "it"));
	Router::new()
		.route("/me", get(me))
		.route("/greet", get(greet))
		.route("/headers", get(headers))
		.route("/wrong-id-type", get(wrong_id_type))
		.route("/documents/{owner}", get(document))
		.route("/sign-out", post(sign_out))
		.merge(guarded("/admin", Policy::role("admin")))
		.merge(guarded("/it-admin", it_admin))
}

fn app(sign_in: &SignIn) -> Router {
	routes()
		.layer(from_fn_with_state(sign_in.clone(), authenticate::<SignIn>))
		.with_state(sign_in.clone())
}

async fn send(app: &Router, method: &str, path: &str, authorization: &[&str]) -> (u16, String) {
	let mut request = Request::builder().method(method).uri(path);
	for value in authorization {
		request = request.header(AUTHORIZATION, *value);
	}
	let request = request.body(Body::empty()).unwrap();
	let response = app.clone().oneshot(request).await.unwrap();
	let status = response.status();
	assert_eq!(
		response.headers().contains_key(WWW_AUTHENTICATE),
		status == StatusCode::UNAUTHORIZED
	);
	let body = axum::body::to_bytes(response.into_body(), 4096)
		.await
		.unwrap();
	(status.as_u16(), String::from_utf8(body.to_vec()).unwrap())
}

async fn get_status(app: &Router, path: &str, token: &str) -> u16 {
	send(app, "GET", path, &[&format!("Bearer {token}")])
		.await
		.0
}

async fn register(sign_in: &SignIn, name: &str) -> (UserAccount<String>, String) {
	let mut user = UserAccount::<String>::create(name);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	let token = sign_in.create_session(&user).await.unwrap();
	(user, token.expose().to_owned())
}

async fn grant(db: &TestDb, user: &UserAccount<String>, role: &Role<String>) {
	SqlUserRoleStore::<_, String>::new(db.pool.clone())
		.create(&UserRole::create(user.id.clone(), role.id.clone()))
		.await
		.unwrap();
}

#[tokio::test]
async fn only_a_valid_session_token_signs_in() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let app = app(&sign_in);
	let (alice, token) = register(&sign_in, "alice").await;
	for scheme in ["Bearer", "bearer", "BEARER"] {
		let sent = format!("{scheme} {token}");
		let (status, body) = send(&app, "GET", "/me", &[&sent]).await;
		assert_eq!((status, body.as_str()), (200, alice.id.as_str()));
	}

	let good = format!("Bearer {token}");
	let stamp = format!("Bearer {}", alice.security_stamp.as_ref().unwrap());
	let id = format!("Bearer {}", alice.id);
	let longer = format!("Bearer {token}0");
	let upper = format!("Bearer {}", token.to_uppercase());
	let basic = format!("Basic {token}");
	let refused: [&[&str]; 13] = [
		&[],
		&[""],
		&["Bearer"],
		&["Bearer "],
		&["Bearer alice"],
		&[&id],
		&[&stamp],
		&[&longer],
		&[&upper],
		&[&basic],
		&[&token],
		// Two headers are ambiguous, in either order.
		&[&good, "Bearer x"],
		&["Bearer x", &good],
	];
	for authorization in refused {
		let (status, body) = send(&app, "GET", "/me", authorization).await;
		assert_eq!((status, body.as_str()), (401, "authentication required"));
		// A public route still answers, but does not know the user.
		let (status, body) = send(&app, "GET", "/greet", authorization).await;
		assert_eq!((status, body.as_str()), (200, "nobody"));
		assert_eq!(send(&app, "GET", "/admin", authorization).await.0, 401);
	}
	let (_, body) = send(&app, "GET", "/greet", &[&good]).await;
	assert_eq!(body, alice.id);
}

#[tokio::test]
async fn expired_and_revoked_sessions_get_401() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let app = app(&sign_in);
	let (mut alice, token) = register(&sign_in, "alice").await;
	let other = sign_in.create_session(&alice).await.unwrap();
	assert_eq!(get_status(&app, "/me", &token).await, 200);
	let sent = format!("Bearer {token}");
	assert_eq!(send(&app, "POST", "/sign-out", &[&sent]).await.0, 204);
	assert_eq!(send(&app, "POST", "/sign-out", &[]).await.0, 401);
	assert_eq!(get_status(&app, "/me", &token).await, 401);
	assert_eq!(get_status(&app, "/me", other.expose()).await, 200);

	users
		.change_password(&mut alice, PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(get_status(&app, "/me", other.expose()).await, 401);

	let token = sign_in.create_session(&alice).await.unwrap();
	assert_eq!(get_status(&app, "/me", token.expose()).await, 200);
	sqlx::raw_sql("UPDATE security_tokens SET expires_at = created_at")
		.execute(&db.pool)
		.await
		.unwrap();
	assert_eq!(get_status(&app, "/me", token.expose()).await, 401);

	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	assert_eq!(get_status(&app, "/me", reset.expose()).await, 401);
}

#[tokio::test]
async fn roles_and_claims_decide_who_passes_a_guard() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let app = app(&sign_in);
	let (alice, alices) = register(&sign_in, "alice").await;
	let (bob, bobs) = register(&sign_in, "bob").await;
	let roles = SqlRoleStore::<_, String>::new(db.pool.clone());
	// The guards ask for "admin".
	let (admin, lookalike) = (Role::create("Admin"), Role::create("\u{e0}dmin"));
	roles.create(&admin).await.unwrap();
	roles.create(&lookalike).await.unwrap();
	grant(&db, &alice, &admin).await;
	grant(&db, &bob, &lookalike).await;
	assert_eq!(get_status(&app, "/admin", &alices).await, 200);
	let sent = format!("Bearer {bobs}");
	let (status, body) = send(&app, "GET", "/admin", &[&sent]).await;
	assert_eq!((status, body.as_str()), (403, "operation not allowed"));

	// The combined policy needs the claim as well, and bob's claim does not help alice.
	let claims = SqlUserClaimStore::<_, String>::new(db.pool.clone());
	for (user, expected) in [(&bob, 403), (&alice, 200)] {
		let mut claim = UserClaim::create(user.id.clone());
		claim.claim_type = Some("department".into());
		claim.claim_value = Some("it".into());
		claims.create(&claim).await.unwrap();
		assert_eq!(get_status(&app, "/it-admin", &alices).await, expected);
		assert_eq!(get_status(&app, "/it-admin", &bobs).await, 403);
	}

	let members = SqlUserRoleStore::<_, String>::new(db.pool.clone());
	axum_identity::core::abstractions::user_role_store::UserRoleStore::remove_from_role(
		&members, &alice.id, &admin.id,
	)
	.await
	.unwrap();
	assert_eq!(get_status(&app, "/admin", &alices).await, 403);
}

#[tokio::test]
async fn a_user_cannot_reach_another_users_resource() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let app = app(&sign_in);
	let (alice, alices) = register(&sign_in, "alice").await;
	let (_, bobs) = register(&sign_in, "bob").await;
	let path = format!("/documents/{}", alice.id);
	assert_eq!(get_status(&app, &path, &alices).await, 200);
	assert_eq!(get_status(&app, &path, &bobs).await, 403);
	assert_eq!(send(&app, "GET", &path, &[]).await.0, 401);
}

#[tokio::test]
async fn an_inner_check_replaces_an_outer_one() {
	let outer = db!(migrated());
	let inner = db!(migrated());
	let (outer, inner) = (sign_in(&outer.pool), sign_in(&inner.pool));
	let (_, token) = register(&outer, "alice").await;
	let layer = from_fn_with_state(outer, authenticate::<SignIn>);
	let nested = app(&inner).layer(layer);
	assert_eq!(get_status(&nested, "/me", &token).await, 401);
}

#[tokio::test]
async fn mistakes_in_the_setup_refuse_access() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, token) = register(&sign_in, "alice").await;
	let admin = Role::create("admin");
	SqlRoleStore::<_, String>::new(db.pool.clone())
		.create(&admin)
		.await
		.unwrap();
	grant(&db, &alice, &admin).await;
	let without_authenticate: Router = routes().with_state(sign_in.clone());
	for path in ["/me", "/admin"] {
		assert_eq!(get_status(&without_authenticate, path, &token).await, 401);
	}
	assert_eq!(
		get_status(&app(&sign_in), "/wrong-id-type", &token).await,
		401
	);
}

#[tokio::test]
async fn a_failed_check_is_a_server_error_and_the_route_does_not_run() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let app = app(&sign_in);
	let (_, token) = register(&sign_in, "alice").await;
	db.pool.close().await;
	let sent = format!("Bearer {token}");
	for path in ["/me", "/greet", "/admin"] {
		let (status, body) = send(&app, "GET", path, &[&sent]).await;
		assert_eq!((status, body.as_str()), (500, "internal server error"));
	}
	assert_eq!(send(&app, "GET", "/greet", &[]).await.0, 200);
}

#[tokio::test]
async fn the_token_is_hidden_from_anything_that_prints_the_headers() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let sent = format!("Bearer {token}");
	let (_, body) = send(&app(&sign_in), "GET", "/headers", &[&sent]).await;
	assert!(body.contains("authorization"), "{body}");
	assert!(!body.contains(&token), "{body}");
	// Also when the request is refused for having two of them.
	let (_, body) = send(&app(&sign_in), "GET", "/headers", &["Bearer x", &sent]).await;
	assert!(!body.contains(&token), "{body}");
}
