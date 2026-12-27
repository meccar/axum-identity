//! The cookie that carries a session token to a browser and back.

use std::time::Duration;

use axum::http::header::{CACHE_CONTROL, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, IntoResponseParts, Response, ResponseParts};

use crate::core::security_token::SecretToken;
use crate::web::InvalidSetting;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SameSite {
	Lax,
	Strict,
}

/// How the session cookie looks. It is always `HttpOnly`, valid for the whole host and for no
/// other, and, except in local development, `Secure` with a name that starts with `__Host-`.
/// Browsers then refuse one that a sibling domain or an unencrypted page tries to set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookieOptions {
	name: String,
	same_site: SameSite,
	secure: bool,
}

impl Default for SessionCookieOptions {
	/// `__Host-session`, with `SameSite=Lax`.
	fn default() -> Self {
		Self {
			name: "session".to_owned(),
			same_site: SameSite::Lax,
			secure: true,
		}
	}
}

impl SessionCookieOptions {
	#[must_use]
	pub fn new() -> Self {
		Self::default()
	}

	/// Uses another name, after `__Host-`. Two applications on one host need different ones, also if
	/// their ports differ.
	///
	/// # Errors
	/// Returns an error unless the name consists of ASCII letters, digits, `-` and `_`.
	pub fn with_name(mut self, name: &str) -> Result<Self, InvalidSetting> {
		let valid = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
		if name.is_empty() || !name.bytes().all(valid) {
			return Err(InvalidSetting::new("cookie name", name));
		}
		name.clone_into(&mut self.name);
		Ok(self)
	}

	/// `SameSite=Strict`: a link from another site then opens the application signed out, until the
	/// next click.
	#[must_use]
	pub fn strict(mut self) -> Self {
		self.same_site = SameSite::Strict;
		self
	}

	/// Drops `Secure` and the `__Host-` prefix, which needs it, for `http://localhost` in browsers that
	/// ask for it, such as Safari. **Never use it anywhere else:** the cookie then crosses the
	/// network in plain text, and other hosts can overwrite it.
	/// [`CookieSessions::with_cookie`](crate::web::csrf::CookieSessions::with_cookie) refuses it for
	/// an origin that is not on this computer.
	#[must_use]
	pub fn insecure_for_local_development(mut self) -> Self {
		self.secure = false;
		self
	}

	pub(crate) fn is_secure(&self) -> bool {
		self.secure
	}

	/// The name as the browser sees it.
	#[must_use]
	pub fn name(&self) -> String {
		let prefix = if self.secure { "__Host-" } else { "" };
		format!("{prefix}{}", self.name)
	}

	/// Hands a token to the browser. Return it from a handler, before the body:
	///
	/// ```
	/// # use axum::response::IntoResponse;
	/// # use axum_identity::{SecretToken, web::cookie::SessionCookieOptions};
	/// fn signed_in(options: &SessionCookieOptions, token: &SecretToken) -> impl IntoResponse {
	///     (options.cookie(token), "welcome")
	/// }
	/// ```
	pub fn cookie(&self, token: &SecretToken) -> SessionCookie {
		SessionCookie {
			options: self.clone(),
			token: Some(token.clone()),
			lifetime: None,
		}
	}

	/// Tells the browser to forget the cookie. End the session on the server **first**, and report a
	/// failure: without its cookie, the user could not try again.
	pub fn removal(&self) -> SessionCookie {
		SessionCookie {
			options: self.clone(),
			token: None,
			lifetime: Some(Duration::ZERO),
		}
	}

	/// Whether `response` sets or removes this cookie.
	pub(crate) fn is_set_by(&self, response: &Response) -> bool {
		let start = format!("{}=", self.name());
		response
			.headers()
			.get_all(SET_COOKIE)
			.iter()
			.any(|value| value.as_bytes().starts_with(start.as_bytes()))
	}

	/// Returns the token in this cookie of a request, for other cookies than the one of the session,
	/// such as the challenge of a two-factor sign-in. `None` also if there are several: one of them may
	/// have been planted.
	///
	/// The origin of the request must have been checked, as
	/// [`authenticate_with`](crate::web::auth::authenticate_with) does, **except for a request with an
	/// `Authorization: Bearer` header**, whatever is in it. That matters only if your CORS settings
	/// allow this header, together with cookies, for an origin that you do not trust.
	#[must_use]
	pub fn find_token(&self, headers: &HeaderMap) -> Option<SecretToken> {
		match self.find(headers) {
			FoundCookie::One(token) => Some(token),
			FoundCookie::None | FoundCookie::Unusable => None,
		}
	}

	/// Finds the cookie in a request, and hides all cookies from anything that prints the headers.
	pub(crate) fn read(&self, headers: &mut HeaderMap) -> FoundCookie {
		if let axum::http::header::Entry::Occupied(mut values) = headers.entry(COOKIE) {
			for header in values.iter_mut() {
				header.set_sensitive(true);
			}
		}
		self.find(headers)
	}

	fn find(&self, headers: &HeaderMap) -> FoundCookie {
		let name = self.name();
		let mut found = FoundCookie::None;
		// HTTP/2 may send several of these headers.
		for header in headers.get_all(COOKIE) {
			for pair in header.as_bytes().split(|&byte| byte == b';') {
				let pair = pair.trim_ascii();
				let split = pair.iter().position(|&byte| byte == b'=');
				let (key, value) = split.map_or((pair, &[][..]), |at| {
					(pair[..at].trim_ascii(), pair[at + 1..].trim_ascii())
				});
				if key != name.as_bytes() {
					continue;
				}
				found = match (found, std::str::from_utf8(value)) {
					(FoundCookie::None, Ok(value)) => {
						FoundCookie::One(SecretToken::from_request(value))
					}
					_ => FoundCookie::Unusable,
				};
			}
		}
		found
	}
}

pub(crate) enum FoundCookie {
	None,
	One(SecretToken),
	/// There are several, so one of them may have been planted. Or it is not text.
	Unusable,
}

/// Sets or removes the session cookie of a response, and keeps the response out of caches.
#[derive(Debug, Clone)]
#[must_use = "a cookie does nothing until it is part of a response"]
pub struct SessionCookie {
	options: SessionCookieOptions,
	token: Option<SecretToken>,
	lifetime: Option<Duration>,
}

impl SessionCookie {
	/// Keeps the cookie when the browser is closed. Give it the lifetime of the session, usually
	/// `TokenOptions::persistent_session_lifetime_secs`: the server ends the session by itself, so
	/// this only tidies up.
	pub fn persistent(mut self, lifetime: Duration) -> Self {
		self.lifetime = Some(lifetime);
		self
	}

	fn header(&self) -> Option<HeaderValue> {
		use std::fmt::Write;
		let token = self.token.as_ref().map_or("", SecretToken::expose);
		// Tokens of this crate are. One read from a request could add attributes.
		if !token.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
			return None;
		}
		let mut text = format!("{}={token}; Path=/; HttpOnly", self.options.name());
		if self.options.secure {
			text.push_str("; Secure");
		}
		text.push_str(match self.options.same_site {
			SameSite::Lax => "; SameSite=Lax",
			SameSite::Strict => "; SameSite=Strict",
		});
		if let Some(lifetime) = self.lifetime {
			let _ = write!(text, "; Max-Age={}", lifetime.as_secs());
		}
		let mut value = HeaderValue::try_from(text).ok()?;
		value.set_sensitive(true);
		Some(value)
	}
}

impl IntoResponseParts for SessionCookie {
	type Error = StatusCode;

	fn into_response_parts(self, mut parts: ResponseParts) -> Result<ResponseParts, StatusCode> {
		let value = self.header().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
		let headers = parts.headers_mut();
		headers.append(SET_COOKIE, value);
		headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
		Ok(parts)
	}
}

impl IntoResponse for SessionCookie {
	fn into_response(self) -> Response {
		(self, ()).into_response()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn text(cookie: &SessionCookie) -> String {
		cookie.header().unwrap().to_str().unwrap().to_owned()
	}

	#[test]
	fn the_cookie_has_exactly_the_required_attributes() {
		let options = SessionCookieOptions::new();
		let token = SecretToken::from_request("abc");
		assert_eq!(
			text(&options.cookie(&token)),
			"__Host-session=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
		);
		assert_eq!(
			text(
				&options
					.clone()
					.strict()
					.cookie(&token)
					.persistent(Duration::from_secs(60))
			),
			"__Host-session=abc; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=60"
		);
		assert_eq!(
			text(&options.removal()),
			"__Host-session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
		);
		let named = options.clone().with_name("my-app_2").unwrap();
		assert_eq!(
			text(&named.cookie(&token)),
			"__Host-my-app_2=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
		);
		assert_eq!(
			text(&named.insecure_for_local_development().cookie(&token)),
			"my-app_2=abc; Path=/; HttpOnly; SameSite=Lax"
		);
		for name in ["", "a b", "a;b", "a=b", "\u{e9}", "a\r\n"] {
			assert!(options.clone().with_name(name).is_err(), "{name:?}");
		}
	}

	#[test]
	fn the_response_is_not_cached_and_hides_the_token() {
		let options = SessionCookieOptions::new();
		let cookie = options.cookie(&SecretToken::from_request("abc"));
		assert!(!format!("{cookie:?}").contains("abc"));
		let body = ([(CACHE_CONTROL, "public")], "body");
		let response = (cookie, body).into_response();
		assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
		assert!(options.is_set_by(&response));
		assert!(!format!("{:?}", response.headers()).contains("abc"));
		let other = options.clone().with_name("other").unwrap();
		assert!(!other.is_set_by(&response));

		// A token from a request must not add attributes.
		let planted = SecretToken::from_request("abc; Domain=example.com");
		let response = options.cookie(&planted).into_response();
		assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
		assert!(!options.is_set_by(&response));
	}

	#[test]
	fn only_a_single_cookie_with_the_exact_name_is_read() {
		let options = SessionCookieOptions::new();
		let read = |values: &[&[u8]]| {
			let mut headers = HeaderMap::new();
			for value in values {
				headers.append(COOKIE, HeaderValue::from_bytes(value).unwrap());
			}
			let found = options.read(&mut headers);
			assert!(headers.values().all(HeaderValue::is_sensitive));
			let token = options.find_token(&headers);
			assert_eq!(token.is_some(), matches!(found, FoundCookie::One(_)));
			match found {
				FoundCookie::None => "none".to_owned(),
				FoundCookie::One(token) => format!("one {}", token.expose()),
				FoundCookie::Unusable => "unusable".to_owned(),
			}
		};
		assert_eq!(read(&[]), "none");
		assert_eq!(read(&[b"__Host-session=a"]), "one a");
		assert_eq!(read(&[b"x=1;  __Host-session=a ;y"]), "one a");
		assert_eq!(read(&[b"x=1", b"__Host-session=a"]), "one a");
		assert_eq!(
			read(&[b"session=a; __Host-session2=b; __host-session=c"]),
			"none"
		);
		assert_eq!(read(&[b"x=__Host-session=a"]), "none");
		assert_eq!(read(&[b"__Host-session=a; __Host-session=a"]), "unusable");
		assert_eq!(
			read(&[b"__Host-session=a", b"__Host-session=b"]),
			"unusable"
		);
		assert_eq!(read(&[b"__Host-session=a; __Host-session"]), "unusable");
		assert_eq!(read(&[b"__Host-session=\xff"]), "unusable");
	}
}
