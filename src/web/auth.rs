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
//! For browsers, [`authenticate_with`] reads the token from a cookie, and refuses requests that other
//! sites make: see [`SessionTransport`].
//!
//! Everything here fails closed: without [`authenticate`], no request counts as signed in.

use std::convert::Infallible;
use std::future::{Future, ready};

use axum::extract::{FromRequestParts, OptionalFromRequestParts, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, Entry, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, request::Parts};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::session_authenticator::SessionAuthenticator;
use crate::core::authorization::{Policy, Principal};
use crate::core::security_token::SecretToken;
use crate::web::cookie::FoundCookie;
use crate::web::csrf::{self, CookieSessions, OriginCheck};

/// Placed in the request by [`authenticate`]. Private, so nothing else can sign a request in.
#[derive(Clone)]
struct SignedIn<TId>(Principal<TId>);

/// Next to [`SignedIn`], for whoever does not know the type of the ID.
#[derive(Clone)]
struct HasSession;

/// Whether the middleware has found a valid session.
pub(super) fn has_session(request: &Request) -> bool {
	request.extensions().get::<HasSession>().is_some()
}

/// The token by which the request asked to be signed in, valid or not.
#[derive(Clone)]
struct Presented(SecretToken);

/// Where the session token of a request may be.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SessionTransport {
	/// In `Authorization: Bearer <token>`. For clients that are not browsers.
	Bearer,
	/// In a cookie, for browsers. The middleware also refuses requests from other sites with 403.
	Cookie(CookieSessions),
	/// In either. If there is a `Bearer` token, right or wrong, the cookie does not count.
	Both(CookieSessions),
}

/// Middleware that identifies the user from the session token of the request.
///
/// A missing or invalid token leaves the request anonymous. If the session cannot be checked, the
/// response is 500 and the route does not run.
pub async fn authenticate<M: SessionAuthenticator>(
	State(authenticator): State<M>,
	request: Request,
	next: Next,
) -> Response {
	identify(&authenticator, &SessionTransport::Bearer, request, next).await
}

/// Like [`authenticate`], with a choice of where the token is.
///
/// ```
/// use axum::{Router, middleware::from_fn_with_state};
/// use axum_identity::SessionAuthenticator;
/// use axum_identity::web::auth::{SessionTransport, authenticate_with};
/// use axum_identity::web::csrf::CookieSessions;
///
/// fn protect<M: SessionAuthenticator>(routes: Router, sign_in: M) -> Router {
///     let browsers = CookieSessions::new("https://app.example.com").expect("a valid origin");
///     let state = (sign_in, SessionTransport::Cookie(browsers));
///     routes.layer(from_fn_with_state(state, authenticate_with::<M>))
/// }
/// ```
///
/// With cookies, put **every** route inside this layer that sets or uses one, also the sign-in: see
/// [`CookieSessions`]. A request from another site gets 403, and the route does not run.
///
/// Answers to a user whom a cookie has signed in get `Cache-Control: no-store`, unless the route says
/// something else: it must not allow shared caches to keep what belongs to one user.
pub async fn authenticate_with<M: SessionAuthenticator>(
	State((authenticator, transport)): State<(M, SessionTransport)>,
	request: Request,
	next: Next,
) -> Response {
	identify(&authenticator, &transport, request, next).await
}

async fn identify<M: SessionAuthenticator>(
	authenticator: &M,
	transport: &SessionTransport,
	mut request: Request,
	next: Next,
) -> Response {
	request.extensions_mut().remove::<SignedIn<M::Id>>();
	request.extensions_mut().remove::<HasSession>();
	request.extensions_mut().remove::<Presented>();
	// Keeps tokens out of anything after this that prints the headers.
	if let Entry::Occupied(mut headers) = request.headers_mut().entry(AUTHORIZATION) {
		for header in headers.iter_mut() {
			header.set_sensitive(true);
		}
	}
	let (browsers, bearer) = match transport {
		SessionTransport::Bearer => (None, true),
		SessionTransport::Cookie(browsers) => (Some(browsers), false),
		SessionTransport::Both(browsers) => (Some(browsers), true),
	};
	let cookie = browsers.map_or(FoundCookie::None, |browsers| {
		browsers.cookie.read(request.headers_mut())
	});
	// Other schemes do not count: a browser adds `Basic` by itself, also to a request that a foreign
	// site makes.
	let browsers = browsers.filter(|_| !has_bearer(request.headers()));
	let mut origin = OriginCheck::Allowed;
	if let Some(browsers) = browsers {
		let has_cookie = !matches!(cookie, FoundCookie::None);
		origin = browsers.check_origin(&request, has_cookie);
		if origin == OriginCheck::Refused {
			return csrf::refusal();
		}
	}
	let token = match (browsers, cookie) {
		(Some(_), FoundCookie::One(token)) => Some(token),
		(None, _) if bearer => bearer_token(request.headers()),
		_ => None,
	};
	if let Some(token) = token {
		match authenticator.authenticate_session(token.expose()).await {
			Ok(Some(user)) => {
				if browsers.is_some_and(|browsers| browsers.needs_token(&request)) {
					request = match csrf::check_token(request, &token).await {
						Ok(request) => request,
						Err(refusal) => return refusal,
					};
				}
				request.extensions_mut().insert(SignedIn(user));
				request.extensions_mut().insert(HasSession);
			}
			Ok(None) => {}
			Err(error) => return error.into_response(),
		}
		request.extensions_mut().insert(Presented(token));
	}
	let signed_in = request.extensions().get::<SignedIn<M::Id>>().is_some();
	let mut response = next.run(request).await;
	// Unlike an `Authorization` header, a cookie does not keep shared caches from storing the answer.
	if signed_in && browsers.is_some() {
		let headers = response.headers_mut();
		headers
			.entry(CACHE_CONTROL)
			.or_insert(HeaderValue::from_static("no-store"));
	}
	if let Some(browsers) = browsers
		&& origin == OriginCheck::Unknown
		&& browsers.cookie.is_set_by(&response)
	{
		return csrf::refusal();
	}
	response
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

/// Extracts the session token itself, from wherever the middleware found it, for
/// `SignInManager::revoke_session`, `change_password` and so on. Without a token, or without the
/// middleware, it answers 401.
///
/// It says nothing about whether the session is valid.
#[derive(Debug, Clone)]
pub struct SessionToken(pub SecretToken);

impl<S: Send + Sync> FromRequestParts<S> for SessionToken {
	type Rejection = Unauthenticated;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Self, Unauthenticated>> + Send {
		ready(presented(parts).ok_or(Unauthenticated))
	}
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for SessionToken {
	type Rejection = Infallible;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Option<Self>, Infallible>> + Send {
		ready(Ok(presented(parts)))
	}
}

fn presented(parts: &Parts) -> Option<SessionToken> {
	let Presented(token) = parts.extensions.get::<Presented>()?;
	Some(SessionToken(token.clone()))
}

/// Extracts the token of the `Authorization` header, also without the middleware. Unlike
/// [`SessionToken`], it never looks at a cookie.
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

/// Whether any `Authorization` header has the scheme `Bearer`, with a usable token or not.
fn has_bearer(headers: &HeaderMap) -> bool {
	headers.get_all(AUTHORIZATION).iter().any(|value| {
		let scheme = value.as_bytes().trim_ascii_start();
		let scheme = scheme.split(u8::is_ascii_whitespace).next();
		scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"bearer"))
	})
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
