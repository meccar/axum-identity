//! Registration, email confirmation, sign-in, protected routes, password reset and sign-out with Axum and `SQLite`.
//!
//! ```bash
//! cargo run --example axum_auth
//! curl -X POST localhost:3000/register -H 'content-type: application/json' \
//!      -d '{"user_name":"alice","email":"alice@example.com","password":"correct horse battery"}'
//! curl -X POST localhost:3000/login -H 'content-type: application/json' \
//!      -d '{"user_name":"alice","password":"correct horse battery"}'
//! curl localhost:3000/me -H 'authorization: Bearer <token from login>'
//! ```
//!
//! Set `ADDRESS` to listen elsewhere, and `DATABASE_URL` to keep the data.
//!
//! Before using this for real, add TLS, limit how often one IP address may call `/register`,
//! `/login`, `/email/confirm` and the `/password` routes, and call `delete_expired_tokens` once a day.
//! `examples/browser_app.rs` shows rate limits, and sessions in cookies.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::web::auth::{AuthenticatedUser, BearerToken, authenticate, authorize};
use axum_identity::{
	Argon2PasswordHasher, AuthMethod, IdentityError, IdentityOptions, Policy, SecretToken,
	SessionStart, SignInManager, SignInResult, TIdentityManager, UserAccount, UserAccountManager,
	UserProfile,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

type SignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;
type Error = IdentityError<sqlx::Error>;

#[derive(Clone)]
struct AppState {
	sign_in: SignIn,
	/// Sends a link to an address. The real one would use a mail service.
	send_mail: SendMail,
}

type SendMail = fn(address: &str, mail: Mail<'_>);

pub(crate) enum Mail<'a> {
	/// The link needs the user's ID as well.
	ConfirmAddress(&'a str, &'a SecretToken),
	/// So does this one.
	ResetPassword(&'a str, &'a SecretToken),
}

/// Only what a caller may choose. `UserAccount` cannot be used here: it is not `Deserialize`.
#[derive(Deserialize)]
struct Registration {
	user_name: String,
	email: String,
	password: String,
}

async fn register(
	State(state): State<AppState>,
	Json(input): Json<Registration>,
) -> Result<(StatusCode, Json<UserProfile<String>>), Error> {
	let mut user = UserAccount::<String>::create(input.user_name);
	user.email = Some(input.email);
	// Checks the name, email address and password, and stores an Argon2id hash.
	let users = state.sign_in.identity_manager();
	users.create(&mut user, &input.password).await?;
	// Until the token comes back, nobody knows whether the address belongs to this user.
	let token = users.generate_email_confirmation_token(&user).await?;
	let address = user.email.as_deref().unwrap_or_default();
	(state.send_mail)(address, Mail::ConfirmAddress(&user.id, &token));
	Ok((StatusCode::CREATED, Json(UserProfile::from(&user))))
}

#[derive(Deserialize)]
struct Confirmation {
	user_id: String,
	token: String,
}

/// The page behind the link sends this. Do not confirm on a `GET`: mail scanners follow links. An ID
/// instead of the address, so that the response time does not tell whether an address is known.
async fn confirm_email(
	State(state): State<AppState>,
	Json(input): Json<Confirmation>,
) -> Result<StatusCode, Error> {
	let users = state.sign_in.identity_manager();
	let user = users.find_by_id(&input.user_id).await?;
	// The same error as for a wrong token.
	let mut user = user.ok_or(IdentityError::InvalidToken)?;
	users.confirm_email(&mut user, &input.token).await?;
	Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Credentials {
	user_name: String,
	password: String,
}

#[derive(Serialize)]
struct Session {
	token: String,
}

async fn login(
	State(state): State<AppState>,
	Json(input): Json<Credentials>,
) -> Result<Response, Error> {
	let attempt = state
		.sign_in
		.authenticate(&input.user_name, &input.password, true)
		.await?;
	let user = match (attempt.result, attempt.user) {
		(SignInResult::Success, Some(user)) => user,
		// `TwoFactorManager::start_challenge` begins the second step: see `browser_app.rs`.
		(SignInResult::RequiresTwoFactor, _) => {
			return Ok((StatusCode::FORBIDDEN, "second factor required").into_response());
		}
		// The same for a wrong password, an unknown user and a locked account. `attempt.failure` has
		// the reason: log it, but never put it in the answer.
		_ => return Ok((StatusCode::UNAUTHORIZED, "sign-in failed").into_response()),
	};
	// The user `authenticate` returned, not one loaded again.
	let start = SessionStart::new([AuthMethod::Password]);
	let token = state.sign_in.create_session_with(&user, start).await?;
	let session = Session {
		token: token.expose().to_owned(),
	};
	Ok(Json(session).into_response())
}

async fn logout(
	State(state): State<AppState>,
	BearerToken(token): BearerToken,
) -> Result<StatusCode, Error> {
	let ended = state.sign_in.revoke_session(token.expose()).await?;
	// `false`: it was over already, or somebody goes on with it under another token. So it is not
	// reported as a success.
	Ok(if ended {
		StatusCode::NO_CONTENT
	} else {
		StatusCode::UNAUTHORIZED
	})
}

/// The extractor protects the route: without a valid session the handler does not run.
async fn me(
	State(state): State<AppState>,
	AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<UserProfile<String>>, Error> {
	let users = state.sign_in.identity_manager();
	let account = users.find_by_id(user.id()).await?;
	let account = account.ok_or(IdentityError::UserNotFound)?;
	Ok(Json(UserProfile::from(&account)))
}

/// Being signed in is not enough for a record that belongs to someone.
async fn notes(
	AuthenticatedUser(user): AuthenticatedUser,
	Path(owner): Path<String>,
) -> Result<String, StatusCode> {
	if user.id() != &owner {
		return Err(StatusCode::FORBIDDEN);
	}
	Ok(format!("notes of {owner}"))
}

#[derive(Deserialize)]
struct PasswordChange {
	current: String,
	new: String,
}

/// Ends every other session of the user, and answers with a new token for this one.
async fn change_password(
	State(state): State<AppState>,
	BearerToken(session): BearerToken,
	Json(input): Json<PasswordChange>,
) -> Result<Json<Session>, Error> {
	// Checks the session itself, and ends it after five wrong passwords.
	let token = state
		.sign_in
		.change_password(session.expose(), &input.current, &input.new)
		.await?;
	Ok(Json(Session {
		token: token.expose().to_owned(),
	}))
}

#[derive(Deserialize)]
struct ForgottenPassword {
	email: String,
}

/// Answers the same whether or not the address is known. The work runs in the background, so that
/// the response time does not tell either.
async fn forgot_password(
	State(state): State<AppState>,
	Json(input): Json<ForgottenPassword>,
) -> StatusCode {
	tokio::spawn(async move {
		let users = state.sign_in.identity_manager();
		let Ok(Some(user)) = users.find_by_email(&input.email).await else {
			return;
		};
		// The stored address, never the one from the request.
		if let Some(address) = &user.email
			&& let Ok(token) = users.generate_password_reset_token(&user).await
		{
			(state.send_mail)(address, Mail::ResetPassword(&user.id, &token));
		}
	});
	StatusCode::ACCEPTED
}

#[derive(Deserialize)]
struct NewPassword {
	user_id: String,
	token: String,
	password: String,
}

/// An ID instead of the address, for the same reason as in [`confirm_email`].
async fn reset_password(
	State(state): State<AppState>,
	Json(input): Json<NewPassword>,
) -> Result<StatusCode, Error> {
	let users = state.sign_in.identity_manager();
	let user = users.find_by_id(&input.user_id).await?;
	// The same error as for a wrong token.
	let mut user = user.ok_or(IdentityError::InvalidToken)?;
	users
		.reset_password(&mut user, &input.token, &input.password)
		.await?;
	Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn app(pool: SqlitePool, send_mail: SendMail) -> Router {
	let users = UserAccountManager::new(SqlUserAccountStore::new(pool));
	let sign_in: SignIn = SignInManager::new(
		users,
		Argon2PasswordHasher::default(),
		IdentityOptions::default(),
	);
	let admin = Router::new()
		.route("/admin", get(|| async { "for administrators" }))
		.route_layer(from_fn_with_state(
			Policy::role("admin"),
			authorize::<String>,
		));
	Router::new()
		.route("/register", post(register))
		.route("/email/confirm", post(confirm_email))
		.route("/login", post(login))
		.route("/logout", post(logout))
		.route("/password/change", post(change_password))
		.route("/password/forgot", post(forgot_password))
		.route("/password/reset", post(reset_password))
		.route("/me", get(me))
		.route("/users/{owner}/notes", get(notes))
		.merge(admin)
		.layer(from_fn_with_state(sign_in.clone(), authenticate::<SignIn>))
		.with_state(AppState { sign_in, send_mail })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".into());
	// One connection that is never closed, because each connection to `:memory:` is a database of
	// its own.
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1)
		.idle_timeout(None)
		.max_lifetime(None)
		.connect(&url)
		.await?;
	axum_identity::migrate(&pool).await?;
	// For the demonstration only: a real token must never be printed or logged.
	let app = app(pool, |address, mail| {
		let (what, token) = match mail {
			Mail::ConfirmAddress(user_id, token) => (format!("confirmation for {user_id}"), token),
			Mail::ResetPassword(user_id, token) => (format!("reset for {user_id}"), token),
		};
		println!("{what}, to {address}: {}", token.expose());
	});
	let address = std::env::var("ADDRESS").unwrap_or_else(|_| "127.0.0.1:3000".into());
	let listener = tokio::net::TcpListener::bind(address).await?;
	println!("listening on http://{}", listener.local_addr()?);
	axum::serve(listener, app).await?;
	Ok(())
}
