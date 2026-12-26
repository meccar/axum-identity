//! A small browser application: sign-in with a cookie, a list of sessions, and rate limits.
//!
//! ```bash
//! cargo run --example browser_app
//! ```
//!
//! Then open <http://localhost:3000> and sign in as `alice` with `correct horse battery`.
//!
//! `ORIGIN` is the address that the browser shows, if it is another one. Behind a proxy, pass its
//! address to `TrustedProxies` as well. For anything but `http://localhost`, remove
//! `insecure_for_local_development`, and use HTTPS.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::middleware::from_fn_with_state;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::web::auth::{
	AuthenticatedUser, SessionToken, SessionTransport, authenticate_with,
};
use axum_identity::web::csrf::{CookieSessions, csrf_token};
use axum_identity::web::limit::{
	AddressLimit, ClientAddress, TooManyRequests, TrustedProxies, client_address, limit_address,
};
use axum_identity::{
	ActionLimits, Argon2PasswordHasher, AuthMethod, IdentityError, IdentityOptions,
	InMemoryRateLimiter, LimitedAction, SessionStart, SignInManager, SignInResult,
	TIdentityManager, UserAccount, UserAccountManager,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

pub(crate) type SignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;
type Error = IdentityError<sqlx::Error>;

#[derive(Clone)]
struct AppState {
	sign_in: SignIn,
	browsers: CookieSessions,
	limiter: InMemoryRateLimiter,
}

#[derive(Deserialize)]
struct Credentials {
	user_name: String,
	password: String,
	#[serde(default)]
	stay_signed_in: bool,
}

async fn login(
	State(state): State<AppState>,
	ClientAddress(address): ClientAddress,
	old: Option<SessionToken>,
	Json(input): Json<Credentials>,
) -> Result<Response, Error> {
	// Before anything that costs time, and with the name as it was typed in: the answer is the same
	// whether or not there is such a user.
	let action = LimitedAction::SignIn;
	let limits = ActionLimits::suggested(action);
	let decision = limits.acquire_account(&state.limiter, action, address, &input.user_name);
	if let Err(refusal) = TooManyRequests::check(decision.await) {
		return Ok(refusal.into_response());
	}
	let attempt = state
		.sign_in
		.authenticate(&input.user_name, &input.password, true)
		.await?;
	let (SignInResult::Success, Some(user)) = (attempt.result, attempt.user) else {
		return Ok((StatusCode::UNAUTHORIZED, "sign-in failed").into_response());
	};
	let start = SessionStart::new([AuthMethod::Password]).persistent(input.stay_signed_in);
	let token = state.sign_in.create_session_with(&user, start).await?;
	// The browser forgets the old session now, so nobody could sign out of it any more.
	if let Some(SessionToken(old)) = old {
		state.sign_in.revoke_session(old.expose()).await?;
	}
	let mut cookie = state.browsers.cookie().cookie(&token);
	if input.stay_signed_in {
		let options = state.sign_in.identity_manager().options();
		let lifetime = options.token.persistent_session_lifetime_secs;
		cookie = cookie.persistent(Duration::from_secs(lifetime));
	}
	Ok((cookie, StatusCode::NO_CONTENT).into_response())
}

/// If the database fails, the cookie stays and the page says so: the session is still open.
async fn logout(
	State(state): State<AppState>,
	SessionToken(token): SessionToken,
) -> Result<impl IntoResponse, Error> {
	state.sign_in.revoke_session(token.expose()).await?;
	Ok((state.browsers.cookie().removal(), StatusCode::NO_CONTENT))
}

#[derive(Serialize)]
struct Me {
	user_name: Option<String>,
	email: Option<String>,
	/// The page sends it back with everything that changes something.
	csrf_token: String,
}

async fn me(
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(token): SessionToken,
) -> Json<Me> {
	Json(Me {
		user_name: user.user_name().map(Into::into),
		email: user.email().map(Into::into),
		csrf_token: csrf_token(&token),
	})
}

#[derive(Serialize)]
struct Session {
	id: Option<String>,
	started_at: Option<i64>,
	last_used_at: Option<i64>,
	current: bool,
}

async fn sessions(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<Vec<Session>>, Error> {
	let current = user.session().and_then(|session| session.id());
	let sessions = state.sign_in.list_sessions(user.id()).await?;
	let sessions = sessions.iter().map(|session| Session {
		id: session.id().map(Into::into),
		started_at: session.started_at(),
		last_used_at: session.last_used_at(),
		current: session.id().is_some() && session.id() == current,
	});
	Ok(Json(sessions.collect()))
}

async fn end_session(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	Path(id): Path<String>,
) -> Result<StatusCode, Error> {
	// The ID of the signed-in user, so that nobody can end someone else's session.
	Ok(
		if state.sign_in.revoke_session_by_id(user.id(), &id).await? {
			StatusCode::NO_CONTENT
		} else {
			StatusCode::NOT_FOUND
		},
	)
}

#[derive(Deserialize)]
struct PasswordChange {
	current: String,
	new: String,
}

/// Ends every other session, and gives this one a new token.
async fn change_password(
	State(state): State<AppState>,
	SessionToken(session): SessionToken,
	Json(input): Json<PasswordChange>,
) -> Result<impl IntoResponse, Error> {
	let token = state
		.sign_in
		.change_password(session.expose(), &input.current, &input.new)
		.await?;
	let cookie = state.browsers.cookie().cookie(&token);
	Ok((cookie, StatusCode::NO_CONTENT))
}

#[derive(Deserialize)]
struct Password {
	password: String,
}

/// Before something sensitive: the manager refuses `change_email` without it.
async fn confirm_password(
	State(state): State<AppState>,
	SessionToken(session): SessionToken,
	Json(input): Json<Password>,
) -> Result<impl IntoResponse, Error> {
	let token = state
		.sign_in
		.confirm_password(session.expose(), &input.password)
		.await?;
	let cookie = state.browsers.cookie().cookie(&token);
	Ok((cookie, StatusCode::NO_CONTENT))
}

#[derive(Deserialize)]
struct NewEmail {
	email: String,
}

/// 403 if the user signed in, or confirmed the password, more than 5 minutes ago.
async fn change_email(
	State(state): State<AppState>,
	SessionToken(session): SessionToken,
	Json(input): Json<NewEmail>,
) -> Result<impl IntoResponse, Error> {
	let token = state
		.sign_in
		.change_email(session.expose(), &input.email)
		.await?;
	let cookie = state.browsers.cookie().cookie(&token);
	Ok((cookie, StatusCode::NO_CONTENT))
}

async fn page() -> impl IntoResponse {
	// No scripts from anywhere else, and no other site may show the page in a frame.
	let policy = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'";
	(
		[(CONTENT_SECURITY_POLICY, policy)],
		Html(include_str!("browser_app.html")),
	)
}

async fn script() -> impl IntoResponse {
	let script = include_str!("browser_app.js");
	([(CONTENT_TYPE, "text/javascript")], script)
}

pub(crate) fn options() -> IdentityOptions {
	let mut options = IdentityOptions::default();
	options.token.session_idle_secs = 3600;
	options
}

pub(crate) fn sign_in(pool: SqlitePool) -> SignIn {
	let users = UserAccountManager::new(SqlUserAccountStore::new(pool));
	SignInManager::new(users, Argon2PasswordHasher::default(), options())
}

pub(crate) fn app(sign_in: SignIn, browsers: CookieSessions) -> Router {
	let limiter = InMemoryRateLimiter::default();
	let transport = SessionTransport::Cookie(browsers.clone());
	let limit = AddressLimit::suggested(limiter.clone(), LimitedAction::SignIn);
	Router::new()
		.route("/login", post(login))
		// For the routes so far.
		.route_layer(from_fn_with_state(
			limit,
			limit_address::<InMemoryRateLimiter>,
		))
		.route("/", get(page))
		.route("/app.js", get(script))
		.route("/logout", post(logout))
		.route("/me", get(me))
		.route("/sessions", get(sessions))
		.route("/sessions/{id}", delete(end_session))
		.route("/password/change", post(change_password))
		.route("/password/confirm", post(confirm_password))
		.route("/email/change", post(change_email))
		.layer(from_fn_with_state(
			(sign_in.clone(), transport),
			authenticate_with::<SignIn>,
		))
		.layer(from_fn_with_state(TrustedProxies::none(), client_address))
		.with_state(AppState {
			sign_in,
			browsers,
			limiter,
		})
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	// One connection that is never closed, because each connection to `:memory:` is a database of
	// its own.
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1)
		.idle_timeout(None)
		.max_lifetime(None)
		.connect("sqlite::memory:")
		.await?;
	axum_identity::migrate(&pool).await?;
	let sign_in = sign_in(pool);
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in
		.identity_manager()
		.create(&mut alice, "correct horse battery")
		.await?;

	let address = std::env::var("ADDRESS").unwrap_or_else(|_| "127.0.0.1:3000".into());
	let listener = tokio::net::TcpListener::bind(address).await?;
	let local = format!("http://localhost:{}", listener.local_addr()?.port());
	let origin = std::env::var("ORIGIN").unwrap_or(local);
	let browsers = CookieSessions::new(&origin)?.require_csrf_token();
	let cookie = browsers.cookie().clone().insecure_for_local_development();
	let app = app(sign_in, browsers.with_cookie(cookie));
	println!("open {origin}");
	let service = app.into_make_service_with_connect_info::<SocketAddr>();
	axum::serve(listener, service).await?;
	Ok(())
}
