//! Sessions and authorization for Axum routes.
//!
//! [`authenticate`] is middleware that checks the session token in `Authorization: Bearer <token>`.
//! It lets every request through, so that public routes keep working. A route is protected by the
//! [`AuthenticatedUser`] extractor, which answers 401, or by the [`authorize`] middleware, which
//! answers 401 or 403.
//!
//! ```
//! use axum::{Router, middleware::from_fn_with_state, routing::get};
//! use axum_identity::web::auth::{AuthenticatedUser, authenticate, authorize};
//! use axum_identity::{Policy, SessionAuthenticator};
//!
//! async fn me(AuthenticatedUser(user): AuthenticatedUser) -> String {
//!     user.id().clone()
//! }
//!
//! fn app<M: SessionAuthenticator<Id = String>>(sign_in: M) -> Router {
//!     let admin = Router::new()
//!         .route("/admin", get(|| async { "for administrators" }))
//!         .route_layer(from_fn_with_state(Policy::role("admin"), authorize::<String>));
//!     Router::new()
//!         .route("/me", get(me))
//!         .merge(admin)
//!         // Last, because it has to run before everything above.
//!         .layer(from_fn_with_state(sign_in, authenticate::<M>))
//! }
//! ```
//!
//! Everything here fails closed: without [`authenticate`], no request counts as signed in.

use std::convert::Infallible;
use std::future::{Future, ready};

use axum::extract::{FromRequestParts, OptionalFromRequestParts, Request, State};
use axum::http::header::{AUTHORIZATION, Entry, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::session_authenticator::SessionAuthenticator;
use crate::core::authorization::{Policy, Principal};
use crate::core::security_token::SecretToken;

/// Placed in the request by [`authenticate`]. Private, so nothing else can sign a request in.
#[derive(Clone)]
struct SignedIn<TId>(Principal<TId>);

/// Middleware that identifies the user from the session token of the request.
///
/// A missing or invalid token leaves the request anonymous. If the session cannot be checked, the
/// response is 500 and the route does not run.
pub async fn authenticate<M: SessionAuthenticator>(
	State(authenticator): State<M>,
	mut request: Request,
	next: Next,
) -> Response {
	request.extensions_mut().remove::<SignedIn<M::Id>>();
	// Keeps tokens out of anything after this that prints the headers.
	if let Entry::Occupied(mut headers) = request.headers_mut().entry(AUTHORIZATION) {
		for header in headers.iter_mut() {
			header.set_sensitive(true);
		}
	}
	if let Some(token) = bearer_token(request.headers()) {
		match authenticator.authenticate_session(token.expose()).await {
			Ok(Some(user)) => {
				request.extensions_mut().insert(SignedIn(user));
			}
			Ok(None) => {}
			Err(error) => return error.into_response(),
		}
	}
	next.run(request).await
}

/// Middleware that lets a request through only if `policy` allows the signed-in user.
///
/// Answers 401 if nobody is signed in, and 403 if the policy refuses. Add it with `route_layer`,
/// inside [`authenticate`] and **after** the routes it protects: Axum applies a layer only to the
/// routes that are already there.
pub async fn authorize<TId: IdentityId>(
	State(policy): State<Policy<TId>>,
	request: Request,
	next: Next,
) -> Response {
	match request.extensions().get::<SignedIn<TId>>() {
		None => Unauthenticated.into_response(),
		Some(SignedIn(user)) if policy.allows(user) => next.run(request).await,
		Some(_) => (StatusCode::FORBIDDEN, "operation not allowed").into_response(),
	}
}

/// Extracts the signed-in user, or answers 401. Use `Option<AuthenticatedUser>` for a route that
/// anyone may call.
///
/// `TId` must be the ID type of the manager given to [`authenticate`]; with another one, every
/// request gets 401.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser<TId = String>(pub Principal<TId>);

impl<TId: IdentityId, S: Send + Sync> FromRequestParts<S> for AuthenticatedUser<TId> {
	type Rejection = Unauthenticated;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Self, Unauthenticated>> + Send {
		ready(signed_in(parts).ok_or(Unauthenticated))
	}
}

impl<TId: IdentityId, S: Send + Sync> OptionalFromRequestParts<S> for AuthenticatedUser<TId> {
	type Rejection = Infallible;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Option<Self>, Infallible>> + Send {
		ready(Ok(signed_in(parts)))
	}
}

fn signed_in<TId: IdentityId>(parts: &Parts) -> Option<AuthenticatedUser<TId>> {
	let SignedIn(user) = parts.extensions.get::<SignedIn<TId>>()?;
	Some(AuthenticatedUser(user.clone()))
}

/// Extracts the session token itself, to sign out with `SignInManager::revoke_session`.
///
/// It says nothing about whether the session is valid.
#[derive(Debug, Clone)]
pub struct BearerToken(pub SecretToken);

impl<S: Send + Sync> FromRequestParts<S> for BearerToken {
	type Rejection = Unauthenticated;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Self, Unauthenticated>> + Send {
		let token = bearer_token(&parts.headers);
		ready(token.map(Self).ok_or(Unauthenticated))
	}
}

/// The response to a request that needs a signed-in user: 401, with the scheme to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unauthenticated;

impl IntoResponse for Unauthenticated {
	fn into_response(self) -> Response {
		let headers = [(WWW_AUTHENTICATE, "Bearer")];
		(StatusCode::UNAUTHORIZED, headers, "authentication required").into_response()
	}
}

/// Returns the token of the only `Authorization` header, if its scheme is `Bearer`.
fn bearer_token(headers: &HeaderMap) -> Option<SecretToken> {
	let mut values = headers.get_all(AUTHORIZATION).iter();
	let value = values.next()?;
	// With two headers, a proxy may have checked a different one.
	if values.next().is_some() {
		return None;
	}
	let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
	let token = token.trim();
	(scheme.eq_ignore_ascii_case("bearer") && !token.is_empty())
		.then(|| SecretToken::from_request(token))
}
