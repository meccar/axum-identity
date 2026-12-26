//! A small browser application: sign-in with a cookie and a second factor, a list of sessions, and
//! rate limits.
//!
//! ```bash
//! cargo run --example browser_app --features mfa
//! ```
//!
//! Then open <http://localhost:3000> and sign in as `alice` with `correct horse battery`.
//!
//! `ORIGIN` is the address that the browser shows, if it is another one. Behind a proxy, pass its
//! address to `TrustedProxies` as well. For anything but `http://localhost`, remove
//! `insecure_for_local_development`, use HTTPS, and load the key for the secrets of the authenticators
//! from a safe place.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::web::auth::{
	AuthenticatedUser, SessionToken, SessionTransport, authenticate_with,
};
use axum_identity::web::cookie::{SessionCookie, SessionCookieOptions};
use axum_identity::web::csrf::{CookieSessions, csrf_token};
use axum_identity::web::limit::{
	AddressLimit, ClientAddress, TooManyRequests, TrustedProxies, client_address, limit_address,
};
use axum_identity::{
	ActionLimits, Argon2PasswordHasher, AuthMethod, IdentityError, IdentityOptions,
	InMemoryRateLimiter, LimitedAction, Principal, SecondFactor, SecretKeys, SecretToken,
	SessionStart, SignInManager, SignInResult, TIdentityManager, TwoFactorManager, UserAccount,
	UserAccountManager,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

pub(crate) type SignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;
type TwoFactor = TwoFactorManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, SecretKeys>;
type Error = IdentityError<sqlx::Error>;

#[derive(Clone)]
struct AppState {
	sign_in: SignIn,
	two_factor: TwoFactor,
	browsers: CookieSessions,
	/// Between the password and the code.
	challenge: SessionCookieOptions,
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
	let user = match (attempt.result, attempt.user) {
		(SignInResult::Success, Some(user)) => user,
		// 202: the page asks for the code. Whoever gets here knows the password.
		(SignInResult::RequiresTwoFactor, Some(user)) => {
			let token = state.two_factor.start_challenge(&user).await?;
			let cookie = state.challenge.cookie(&token);
			let cookie = cookie.persistent(Duration::from_secs(300));
			return Ok((cookie, StatusCode::ACCEPTED).into_response());
		}
		_ => return Ok((StatusCode::UNAUTHORIZED, "sign-in failed").into_response()),
	};
	let start = SessionStart::new([AuthMethod::Password]).persistent(input.stay_signed_in);
	let token = state.sign_in.create_session_with(&user, start).await?;
	signed_in(&state, old, &token, input.stay_signed_in).await
}

/// A code from the authenticator, or a recovery code. They look different.
fn second_factor(code: &str) -> SecondFactor<'_> {
	if code.chars().filter(|c| !c.is_whitespace()).count() > 6 {
		SecondFactor::RecoveryCode(code)
	} else {
		SecondFactor::Code(code)
	}
}

#[derive(Deserialize)]
struct SignInCode {
	code: String,
	#[serde(default)]
	stay_signed_in: bool,
}

/// The second step.
async fn login_code(
	State(state): State<AppState>,
	headers: HeaderMap,
	old: Option<SessionToken>,
	Json(input): Json<SignInCode>,
) -> Result<Response, Error> {
	let refused = (StatusCode::UNAUTHORIZED, "sign-in failed");
	let Some(challenge) = state.challenge.find_token(&headers) else {
		return Ok(refused.into_response());
	};
	let factor = second_factor(&input.code);
	let attempt = state
		.two_factor
		.complete_sign_in(challenge.expose(), factor, input.stay_signed_in)
		.await?;
	let Some(token) = attempt.session else {
		// A real application logs `attempt.failure`, and writes to the user when it is `Paused`:
		// someone else may know the password.
		return Ok(refused.into_response());
	};
	let response = signed_in(&state, old, &token, input.stay_signed_in).await?;
	Ok((state.challenge.removal(), response).into_response())
}

/// Hands the new session to the browser.
async fn signed_in(
	state: &AppState,
	old: Option<SessionToken>,
	token: &SecretToken,
	stay_signed_in: bool,
) -> Result<Response, Error> {
	// The browser forgets the old session now, so nobody could sign out of it any more.
	if let Some(SessionToken(old)) = old {
		state.sign_in.revoke_session(old.expose()).await?;
	}
	let mut cookie = state.browsers.cookie().cookie(token);
	if stay_signed_in {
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
	two_factor: bool,
	recovery_codes_left: u64,
	/// The page sends it back with everything that changes something.
	csrf_token: String,
}

async fn me(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(token): SessionToken,
) -> Result<Json<Me>, Error> {
	let status = state.two_factor.status(user.id()).await?;
	Ok(Json(Me {
		user_name: user.user_name().map(Into::into),
		email: user.email().map(Into::into),
		two_factor: status.enabled,
		recovery_codes_left: status.recovery_codes_left,
		csrf_token: csrf_token(&token),
	}))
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

/// The cookie for the new token of a session. If the user wanted to stay signed in, it has to outlive
/// the browser again. The session says so by its length.
async fn renewed_cookie(
	state: &AppState,
	user: &Principal<String>,
	token: &SecretToken,
) -> Result<SessionCookie, Error> {
	let cookie = state.browsers.cookie().cookie(token);
	let current = user.session().and_then(|session| session.id());
	let sessions = state.sign_in.list_sessions(user.id()).await?;
	let session = sessions
		.iter()
		.find(|session| session.id().is_some() && session.id() == current);
	let Some((session, started_at)) = session.and_then(|s| Some((s, s.started_at()?))) else {
		return Ok(cookie);
	};
	let lifetime = u64::try_from(session.expires_at() - started_at).unwrap_or(0);
	let options = state.sign_in.identity_manager().options();
	Ok(if lifetime > options.token.session_lifetime_secs {
		cookie.persistent(Duration::from_secs(lifetime))
	} else {
		cookie
	})
}

#[derive(Deserialize)]
struct PasswordChange {
	current: String,
	new: String,
}

/// Ends every other session, and gives this one a new token.
async fn change_password(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(session): SessionToken,
	Json(input): Json<PasswordChange>,
) -> Result<impl IntoResponse, Error> {
	let token = state
		.sign_in
		.change_password(session.expose(), &input.current, &input.new)
		.await?;
	let cookie = renewed_cookie(&state, &user, &token).await?;
	Ok((cookie, StatusCode::NO_CONTENT))
}

#[derive(Deserialize)]
struct Proof {
	password: String,
	/// `change_email` needs it from a user with two-factor on. The two-factor settings do not: they take
	/// a code themselves, and no code works twice.
	code: Option<String>,
}

/// Before something sensitive: the managers refuse it without a recent proof.
async fn confirm_password(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(session): SessionToken,
	Json(input): Json<Proof>,
) -> Result<impl IntoResponse, Error> {
	let (session, password) = (session.expose(), &input.password);
	let token = if let Some(code) = &input.code {
		let factor = second_factor(code);
		let confirmed = state.two_factor.confirm_identity(session, password, factor);
		confirmed.await?
	} else {
		state.sign_in.confirm_password(session, password).await?
	};
	let cookie = renewed_cookie(&state, &user, &token).await?;
	Ok((cookie, StatusCode::NO_CONTENT))
}

#[derive(Deserialize)]
struct NewEmail {
	email: String,
}

/// 403 if the user signed in, or confirmed the password, more than 5 minutes ago. A real application
/// also tells the old address.
async fn change_email(
	State(state): State<AppState>,
	ClientAddress(address): ClientAddress,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(session): SessionToken,
	Json(input): Json<NewEmail>,
) -> Result<Response, Error> {
	// By user, because the answer tells whether someone else has the address.
	let action = LimitedAction::EmailChange;
	let limits = ActionLimits::suggested(action);
	let decision = limits.acquire_account(&state.limiter, action, address, user.id());
	if let Err(refusal) = TooManyRequests::check(decision.await) {
		return Ok(refusal.into_response());
	}
	let token = state
		.sign_in
		.change_email(session.expose(), &input.email)
		.await?;
	let cookie = renewed_cookie(&state, &user, &token).await?;
	Ok((cookie, StatusCode::NO_CONTENT).into_response())
}

#[derive(Deserialize)]
struct Code {
	code: Option<String>,
}

/// Returns the secret for a new authenticator. With two-factor on, this takes a code from the old one.
async fn enroll(
	State(state): State<AppState>,
	SessionToken(session): SessionToken,
	Json(input): Json<Code>,
) -> Result<impl IntoResponse, Error> {
	let current = input.code.as_deref().map(second_factor);
	let enrollment = state
		.two_factor
		.begin_enrollment(session.expose(), current)
		.await?;
	let body = serde_json::json!({
		"secret": enrollment.secret.expose(),
		// A real page draws a QR code from it, by itself: the link contains the secret.
		"link": enrollment.link.expose(),
	});
	Ok(([(CACHE_CONTROL, "no-store")], Json(body)))
}

/// Turns two-factor on, and returns the recovery codes.
async fn confirm_enrollment(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(session): SessionToken,
	Json(input): Json<Code>,
) -> Result<impl IntoResponse, Error> {
	let code = input.code.unwrap_or_default();
	let enabled = state
		.two_factor
		.confirm_enrollment(session.expose(), &code)
		.await?;
	let cookie = renewed_cookie(&state, &user, &enabled.session).await?;
	Ok((cookie, Json(texts(&enabled.recovery_codes))))
}

async fn new_recovery_codes(
	State(state): State<AppState>,
	SessionToken(session): SessionToken,
	Json(input): Json<Code>,
) -> Result<impl IntoResponse, Error> {
	let code = input.code.unwrap_or_default();
	let codes = state
		.two_factor
		.regenerate_recovery_codes(session.expose(), &code)
		.await?;
	Ok(([(CACHE_CONTROL, "no-store")], Json(texts(&codes))))
}

fn texts(codes: &[SecretToken]) -> Vec<String> {
	codes.iter().map(|code| code.expose().to_owned()).collect()
}

async fn disable_two_factor(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
	SessionToken(session): SessionToken,
	Json(input): Json<Code>,
) -> Result<impl IntoResponse, Error> {
	let code = input.code.unwrap_or_default();
	let token = state
		.two_factor
		.disable(session.expose(), second_factor(&code))
		.await?;
	let cookie = renewed_cookie(&state, &user, &token).await?;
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

pub(crate) fn app(sign_in: SignIn, browsers: CookieSessions, keys: SecretKeys) -> Router {
	let limiter = InMemoryRateLimiter::default();
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "Browser example");
	let challenge = browsers.cookie().clone().with_name("two-factor");
	let challenge = challenge.expect("a valid name");
	let code_limit = AddressLimit::suggested(limiter.clone(), LimitedAction::SecondFactor);
	let second_step = Router::new()
		.route("/login/code", post(login_code))
		.route_layer(from_fn_with_state(
			code_limit,
			limit_address::<InMemoryRateLimiter>,
		));
	let transport = SessionTransport::Cookie(browsers.clone());
	let limit = AddressLimit::suggested(limiter.clone(), LimitedAction::SignIn);
	Router::new()
		.route("/login", post(login))
		// For the routes so far.
		.route_layer(from_fn_with_state(
			limit,
			limit_address::<InMemoryRateLimiter>,
		))
		.merge(second_step)
		.route("/", get(page))
		.route("/app.js", get(script))
		.route("/logout", post(logout))
		.route("/me", get(me))
		.route("/sessions", get(sessions))
		.route("/sessions/{id}", delete(end_session))
		.route("/password/change", post(change_password))
		.route("/password/confirm", post(confirm_password))
		.route("/email/change", post(change_email))
		.route("/two-factor/enroll", post(enroll))
		.route("/two-factor/confirm", post(confirm_enrollment))
		.route("/two-factor/recovery-codes", post(new_recovery_codes))
		.route("/two-factor/disable", post(disable_two_factor))
		.layer(from_fn_with_state(
			(sign_in.clone(), transport),
			authenticate_with::<SignIn>,
		))
		.layer(from_fn_with_state(TrustedProxies::none(), client_address))
		.with_state(AppState {
			sign_in,
			two_factor,
			browsers,
			challenge,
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
	// Only because the database ends with the program too. A real application needs the same key again.
	let keys = SecretKeys::new("example", &SecretKeys::generate_key())?;
	let app = app(sign_in, browsers.with_cookie(cookie)?, keys);
	println!("open {origin}");
	let service = app.into_make_service_with_connect_info::<SocketAddr>();
	axum::serve(listener, service).await?;
	Ok(())
}
