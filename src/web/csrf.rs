//! Protection against requests that another site makes with the user's cookie, or to sign the user in
//! to someone else's account (cross-site request forgery).
//!
//! It is part of [`authenticate_with`](crate::web::auth::authenticate_with), because a cookie is not
//! safe without it.

use axum::RequestExt;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Request;
use axum::http::header::{CONTENT_TYPE, HeaderName, ORIGIN, UPGRADE};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::core::security_token::{SecretToken, hex, random_bytes};
use crate::web::InvalidSetting;
use crate::web::cookie::SessionCookieOptions;

/// The request header that carries the token of [`csrf_token`].
pub const CSRF_HEADER: &str = "x-csrf-token";

/// The field of an `application/x-www-form-urlencoded` form that carries the token of
/// [`csrf_token`].
pub const CSRF_FIELD: &str = "csrf_token";

/// The largest form that is searched for [`CSRF_FIELD`], also if the host allows larger bodies. The
/// same as Axum's own limit.
const MAX_FORM: usize = 2 * 1024 * 1024;

const FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Session cookies, and which requests may use them.
///
/// Anything but a plain `GET`, `HEAD` or `OPTIONS` has to come from the application's own pages,
/// **signed in or not**: a foreign site must not be able to sign the user in either. A request
/// with a `Bearer` token is exempt, since no browser adds one by itself, and its cookie does not
/// count.
///
/// This does not help if a `GET` changes something, or if someone can run scripts in your pages.
///
/// - Middleware that changes the method of a request, such as one that reads `_method` or
///   `X-HTTP-Method-Override`, has to run **before** this check, so that a `GET` cannot become a
///   `POST` after it. Better do without.
/// - A request with an `Authorization: Bearer` header is not checked, because no form or link of
///   another site can add one. A script there can, if your CORS settings allow this header for its
///   origin, so never allow it for origins that you do not trust.
#[derive(Debug, Clone)]
pub struct CookieSessions {
	pub(crate) cookie: SessionCookieOptions,
	own_origin: String,
	trusted_origins: Vec<String>,
	pub(crate) requires_token: bool,
	allows_unknown_origin: bool,
}

impl CookieSessions {
	/// `origin` is the address of the application as browsers show it, such as
	/// `https://app.example.com`. It is not taken from the request, because a proxy may change the
	/// `Host` header there, and a client chooses it.
	///
	/// # Errors
	/// Returns an error if `origin` is not a scheme, a host and perhaps a port.
	pub fn new(origin: &str) -> Result<Self, InvalidSetting> {
		Ok(Self {
			cookie: SessionCookieOptions::default(),
			own_origin: parse_origin(origin)?,
			trusted_origins: Vec::new(),
			requires_token: false,
			allows_unknown_origin: false,
		})
	}

	/// # Errors
	/// Returns an error for a cookie that is
	/// [insecure](SessionCookieOptions::insecure_for_local_development), unless the origin is on this
	/// computer: `localhost`, a name that ends in `.localhost`, or an address such as `127.0.0.1`.
	pub fn with_cookie(mut self, cookie: SessionCookieOptions) -> Result<Self, InvalidSetting> {
		if !cookie.is_secure() && !is_local(&self.own_origin) {
			let setting = "origin for an insecure cookie";
			return Err(InvalidSetting::new(setting, &self.own_origin));
		}
		self.cookie = cookie;
		Ok(self)
	}

	/// The cookie to set at sign-in and to remove at sign-out.
	#[must_use]
	pub fn cookie(&self) -> &SessionCookieOptions {
		&self.cookie
	}

	/// Lets the pages of another origin send requests as the user. No other one may, not even a
	/// subdomain. For scripts there, the host has to allow it with CORS as well.
	///
	/// # Errors
	/// The same as [`Self::new`].
	pub fn trust_origin(mut self, origin: &str) -> Result<Self, InvalidSetting> {
		self.trusted_origins.push(parse_origin(origin)?);
		Ok(self)
	}

	/// Also asks for the token of [`csrf_token`] in each `POST`, `PUT` and so on of a signed-in user, in
	/// [`CSRF_HEADER`] or [`CSRF_FIELD`]. A second layer, off by default.
	///
	/// To find the field, the whole form is read before the handler runs: up to 2 MiB, or less if a
	/// smaller `DefaultBodyLimit` is known by then. **Add that layer after `authenticate_with`**, so that
	/// it is outside. One on the route itself comes too late.
	///
	/// A sign-in form has no session to take it from, and a browser cannot add it to a WebSocket. For
	/// those, the origin decides alone.
	#[must_use]
	pub fn require_csrf_token(mut self) -> Self {
		self.requires_token = true;
		self
	}

	/// Accepts requests that do not say where they come from, for clients that are not browsers and
	/// have neither a session cookie nor a `Bearer` token, for example to register. Current browsers
	/// always say it.
	///
	/// Such a request cannot obtain a session cookie: a response that sets one becomes a 403. **That
	/// holds for this cookie only.** One of your own, such as the challenge of a two-factor sign-in,
	/// gets through.
	#[must_use]
	pub fn allow_clients_without_origin(mut self) -> Self {
		self.allows_unknown_origin = true;
		self
	}

	/// Whether a request without a `Bearer` token may go on.
	pub(crate) fn check_origin(&self, request: &Request, has_cookie: bool) -> OriginCheck {
		if !needs_check(request) {
			return OriginCheck::Allowed;
		}
		let headers = request.headers();
		let origin = only(headers, &ORIGIN);
		let trusted = || {
			origin
				.is_some_and(|origin| self.trusted_origins.iter().any(|trusted| trusted == origin))
		};
		let allowed = match (only(headers, &FETCH_SITE), origin) {
			(Some("same-origin" | "none"), _) => true,
			(Some(_), _) => trusted(),
			(None, Some(origin)) => origin == self.own_origin || trusted(),
			(None, None) if self.allows_unknown_origin && !has_cookie => {
				return OriginCheck::Unknown;
			}
			(None, None) => false,
		};
		if allowed {
			OriginCheck::Allowed
		} else {
			OriginCheck::Refused
		}
	}

	/// Whether a request that a cookie has signed in must carry a token.
	pub(crate) fn needs_token(&self, request: &Request) -> bool {
		self.requires_token
			&& needs_check(request)
			&& !is_web_socket(request.headers())
			&& request.method() != Method::CONNECT
	}
}

/// Whether an origin that went through [`parse_origin`] is on this computer.
fn is_local(origin: &str) -> bool {
	let Some(host) = origin.parse::<Uri>().ok().and_then(|uri| {
		let host = uri.host()?;
		Some(host.trim_matches(['[', ']']).to_owned())
	}) else {
		return false;
	};
	host == "localhost"
		|| host.ends_with(".localhost")
		|| host
			.parse::<std::net::IpAddr>()
			.is_ok_and(|address| address.is_loopback())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OriginCheck {
	Allowed,
	/// The request does not say where it comes from, and may go on without a session.
	Unknown,
	Refused,
}

/// The value of a header, if there is one. Several, or one that is not text, give an empty value,
/// which is never right.
fn only<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
	let mut values = headers.get_all(name).iter();
	let value = values.next()?;
	if values.next().is_some() {
		return Some("");
	}
	Some(value.to_str().unwrap_or_default())
}

/// A WebSocket starts as a `GET` in HTTP/1.1, and as a `CONNECT` in HTTP/2.
fn is_web_socket(headers: &HeaderMap) -> bool {
	headers.get_all(UPGRADE).iter().any(|value| {
		let mut protocols = value.as_bytes().split(|&byte| byte == b',');
		protocols.any(|protocol| protocol.trim_ascii().eq_ignore_ascii_case(b"websocket"))
	})
}

fn needs_check(request: &Request) -> bool {
	let safe = matches!(
		*request.method(),
		Method::GET | Method::HEAD | Method::OPTIONS
	);
	!safe || is_web_socket(request.headers())
}

/// The form in which browsers send it: lower case, and without the usual port.
fn parse_origin(origin: &str) -> Result<String, InvalidSetting> {
	let invalid = || InvalidSetting::new("origin", origin);
	let uri: Uri = origin.parse().map_err(|_| invalid())?;
	let scheme = uri.scheme_str().ok_or_else(invalid)?.to_ascii_lowercase();
	let authority = uri.authority().ok_or_else(invalid)?.as_str();
	let host = uri.host().unwrap_or_default().to_ascii_lowercase();
	let usual_port = match scheme.as_str() {
		"https" => 443,
		"http" => 80,
		_ => return Err(invalid()),
	};
	if host.is_empty() || authority.contains('@') || uri.path() != "/" || uri.query().is_some() {
		return Err(invalid());
	}
	// What is left of the authority must be a port, or nothing.
	let port = &authority[host.len()..];
	match port.strip_prefix(':').map(str::parse::<u16>) {
		None if port.is_empty() => Ok(format!("{scheme}://{host}")),
		Some(Ok(port)) if port == usual_port => Ok(format!("{scheme}://{host}")),
		Some(Ok(port)) => Ok(format!("{scheme}://{host}:{port}")),
		_ => Err(invalid()),
	}
}

fn digest(session: &SecretToken) -> [u8; 32] {
	let mut hasher = Sha256::new();
	hasher.update("csrf\0");
	hasher.update(session.expose());
	hasher.finalize().into()
}

/// The token that a page sends back in [`CSRF_HEADER`] or [`CSRF_FIELD`], for
/// [`CookieSessions::require_csrf_token`].
///
/// It belongs to one session token, so a new one is needed after each sign-in, password change and
/// so on. It cannot be used to sign in. It looks different each time, so that a compressed page does
/// not give it away bit by bit; all of them stay valid.
#[must_use]
pub fn csrf_token(session: &SecretToken) -> String {
	let mask = random_bytes();
	let mut masked = digest(session);
	for (byte, mask) in masked.iter_mut().zip(mask) {
		*byte ^= mask;
	}
	hex(&mask) + &hex(&masked)
}

fn is_csrf_token(session: &SecretToken, token: &[u8]) -> bool {
	let digit = |byte: u8| char::from(byte).to_digit(16);
	let Some(digits) = token.iter().map(|&b| digit(b)).collect::<Option<Vec<_>>>() else {
		return false;
	};
	if digits.len() != 128 {
		return false;
	}
	let byte = |at: usize| u8::try_from(digits[2 * at] * 16 + digits[2 * at + 1]).unwrap_or(0);
	let given: Vec<u8> = (0..32).map(|at| byte(at) ^ byte(32 + at)).collect();
	given.ct_eq(&digest(session)).into()
}

/// Returns the request if it carries the right token, or the response that refuses it.
pub(crate) async fn check_token(
	request: Request,
	session: &SecretToken,
) -> Result<Request, Response> {
	let header = HeaderName::from_static(CSRF_HEADER);
	if request.headers().contains_key(&header) {
		let token = only(request.headers(), &header);
		return if token.is_some_and(|token| is_csrf_token(session, token.as_bytes())) {
			Ok(request)
		} else {
			Err(refusal())
		};
	}
	let content_type = request.headers().get(CONTENT_TYPE);
	let is_form = content_type.is_some_and(|value| {
		let kind = value.as_bytes().split(|&byte| byte == b';').next();
		kind.is_some_and(|kind| {
			kind.trim_ascii()
				.eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
		})
	});
	if !is_form {
		return Err(refusal());
	}
	// The limit of the host, if there is one, and Axum's own otherwise.
	let (parts, body) = request.with_limited_body().into_parts();
	let Ok(body) = to_bytes(body, MAX_FORM).await else {
		return Err(StatusCode::PAYLOAD_TOO_LARGE.into_response());
	};
	if form_token(&body).is_some_and(|token| is_csrf_token(session, token)) {
		Ok(Request::from_parts(parts, Body::from(body)))
	} else {
		Err(refusal())
	}
}

/// Neither the name nor a valid value has characters that a form would encode.
fn form_token(body: &Bytes) -> Option<&[u8]> {
	body.split(|&byte| byte == b'&').find_map(|field| {
		field
			.strip_prefix(CSRF_FIELD.as_bytes())?
			.strip_prefix(b"=")
	})
}

pub(crate) fn refusal() -> Response {
	(StatusCode::FORBIDDEN, "request from another site").into_response()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn an_insecure_cookie_needs_an_origin_on_this_computer() {
		let set = |origin| {
			let cookie = SessionCookieOptions::new();
			let sessions = CookieSessions::new(origin).unwrap();
			assert!(sessions.clone().with_cookie(cookie.clone()).is_ok());
			sessions.with_cookie(cookie.insecure_for_local_development())
		};
		for local in [
			"http://localhost:3000",
			"http://app.localhost",
			"http://127.0.0.1:3000",
			"https://[::1]:8443",
		] {
			assert!(set(local).is_ok(), "{local}");
		}
		for public in [
			"https://app.example.com",
			"http://localhost.example.com",
			"http://notlocalhost",
			"http://192.168.0.1:3000",
			"http://[2001:db8::1]",
		] {
			assert!(set(public).is_err(), "{public}");
		}
	}

	#[test]
	fn origins_are_written_as_browsers_do() {
		for (given, origin) in [
			("https://app.example.com", "https://app.example.com"),
			("HTTPS://App.Example.com:443/", "https://app.example.com"),
			("http://localhost:3000", "http://localhost:3000"),
			("http://localhost:80", "http://localhost"),
			("https://localhost:80", "https://localhost:80"),
			("https://[::1]:8443", "https://[::1]:8443"),
			("https://[::1]", "https://[::1]"),
		] {
			assert_eq!(parse_origin(given).unwrap(), origin, "{given}");
		}
		for wrong in [
			"",
			"null",
			"*",
			"app.example.com",
			"//app.example.com",
			"ftp://example.com",
			"https://",
			"https://example.com/app",
			"https://example.com?a",
			"https://user@example.com",
			"https://example.com:",
			"https://example.com:99999",
			"https://*.example.com:x",
			"https://\u{e9}.example.com",
		] {
			assert!(parse_origin(wrong).is_err(), "{wrong}");
		}
	}

	#[test]
	fn a_csrf_token_belongs_to_one_session_and_looks_new_each_time() {
		let (a, b) = (SecretToken::generate(), SecretToken::generate());
		let (first, second) = (csrf_token(&a), csrf_token(&a));
		assert_ne!(first, second);
		assert_ne!(first[64..], second[64..]);
		assert!(is_csrf_token(&a, first.as_bytes()));
		assert!(is_csrf_token(&a, second.as_bytes()));
		assert!(!is_csrf_token(&b, first.as_bytes()));
		let changed = format!(
			"{}{}",
			&first[..127],
			if first.ends_with('0') { '1' } else { '0' }
		);
		for wrong in [
			"",
			"00",
			&"0".repeat(128),
			&first[..126],
			a.expose(),
			&changed,
		] {
			assert!(!is_csrf_token(&a, wrong.as_bytes()), "{wrong}");
		}
	}
}
