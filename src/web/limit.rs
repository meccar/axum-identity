//! Rate limits for Axum routes: whose request it is, and the answer when there were too many.
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! use axum::extract::State;
//! use axum::{Router, middleware::from_fn_with_state, routing::post};
//! use axum_identity::web::limit::{
//!     AddressLimit, ClientAddress, TooManyRequests, TrustedProxies, client_address, limit_address,
//! };
//! use axum_identity::{ActionLimits, InMemoryRateLimiter, LimitedAction};
//!
//! type Limiter = InMemoryRateLimiter;
//!
//! async fn login(
//!     State(limiter): State<Limiter>,
//!     ClientAddress(address): ClientAddress,
//! ) -> Result<(), TooManyRequests> {
//!     let action = LimitedAction::SignIn;
//!     let limits = ActionLimits::suggested(action);
//!     // Before `authenticate`, so that a refused attempt costs nothing.
//!     let decision = limits.acquire_account(&limiter, action, address, "alice").await;
//!     TooManyRequests::check(decision)?;
//!     Ok(())
//! }
//!
//! // Create one when the application starts. Clones count together, but each new one counts anew.
//! let limiter = Limiter::default();
//! let limit = AddressLimit::suggested(limiter.clone(), LimitedAction::SignIn);
//! let app: Router = Router::new()
//!     .route("/login", post(login))
//!     .route_layer(from_fn_with_state(limit, limit_address::<Limiter>))
//!     // Outermost, because the layer above needs it.
//!     .layer(from_fn_with_state(TrustedProxies::none(), client_address))
//!     .with_state(limiter);
//! # let tested = app.clone();
//! // The address comes from here:
//! let service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
//! # // This example was wrong once, and limited nothing.
//! # let from = |last: u8| {
//! #     let peer = std::net::SocketAddr::from(([192, 0, 2, last], 4711));
//! #     tested.clone().layer(axum::extract::connect_info::MockConnectInfo(peer))
//! # };
//! # let allowed = async |last: u8| {
//! #     let mut allowed = 0;
//! #     for _ in 0..100 {
//! #         let request = axum::http::Request::post("/login");
//! #         let request = request.body(axum::body::Body::empty()).unwrap();
//! #         let response = tower::ServiceExt::oneshot(from(last), request).await.unwrap();
//! #         allowed += u32::from(response.status() == 200);
//! #     }
//! #     allowed
//! # };
//! # assert_eq!(allowed(1).await, 10);
//! # assert_eq!(allowed(2).await, 10);
//! # }
//! ```

use std::future::{Future, ready};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::core::rate_limit::{ActionLimits, Decision, LimitedAction, RateLimiter};
use crate::web::InvalidSetting;
use crate::web::auth::{Unauthenticated, has_session};

/// The proxies whose `X-Forwarded-For` header counts.
///
/// List only your own, by address or network (`10.0.0.0/8`). Whoever can connect from a listed
/// address can claim to be anyone.
///
/// **Each of them has to add the address it was called from to the header, or replace the header.**
/// One that passes it on unchanged lets every client choose its own address. In nginx, that takes
/// `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
	networks: Vec<Network>,
}

impl TrustedProxies {
	/// For an application that clients connect to directly.
	#[must_use]
	pub fn none() -> Self {
		Self::default()
	}

	/// # Errors
	/// Returns an error if one is neither an address nor a network such as `10.0.0.0/8`.
	pub fn new<'a>(proxies: impl IntoIterator<Item = &'a str>) -> Result<Self, InvalidSetting> {
		let networks = proxies
			.into_iter()
			.map(str::parse)
			.collect::<Result<_, _>>();
		Ok(Self {
			networks: networks?,
		})
	}

	fn contains(&self, address: IpAddr) -> bool {
		self.networks
			.iter()
			.any(|network| network.contains(address))
	}

	/// The address of the client: `peer`, whose connection it is, unless that is a listed proxy. Then
	/// `X-Forwarded-For` is read from the right, and the first address that is not a listed proxy
	/// counts. The client could have made up everything to the left of that.
	#[must_use]
	pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
		let mut client = peer.to_canonical();
		let values: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
		let mut hops = values
			.iter()
			.rev()
			.flat_map(|value| value.as_bytes().rsplit(|&byte| byte == b','));
		while self.contains(client) {
			// Nothing to the left of something unreadable can be trusted.
			let Some(hop) = hops.next().and_then(parse_hop) else {
				break;
			};
			client = hop;
		}
		client
	}
}

/// Some proxies add the port.
fn parse_hop(hop: &[u8]) -> Option<IpAddr> {
	let hop = std::str::from_utf8(hop).ok()?.trim();
	let address = hop
		.parse::<IpAddr>()
		.or_else(|_| hop.parse::<SocketAddr>().map(|address| address.ip()));
	address.ok().map(|address| address.to_canonical())
}

#[derive(Debug, Clone, Copy)]
struct Network {
	address: IpAddr,
	prefix: u32,
}

impl Network {
	fn contains(self, address: IpAddr) -> bool {
		let differs = |a: u128, b: u128, bits: u32| {
			let host_bits = bits - self.prefix;
			// Shifting by the full width is an error, and means that every address matches.
			(a ^ b).checked_shr(host_bits).unwrap_or(0) != 0
		};
		match (self.address, address) {
			(IpAddr::V4(a), IpAddr::V4(b)) => !differs(a.to_bits().into(), b.to_bits().into(), 32),
			(IpAddr::V6(a), IpAddr::V6(b)) => !differs(a.to_bits(), b.to_bits(), 128),
			_ => false,
		}
	}
}

impl FromStr for Network {
	type Err = InvalidSetting;

	fn from_str(text: &str) -> Result<Self, InvalidSetting> {
		let invalid = || InvalidSetting::new("proxy", text);
		let (address, prefix) = text
			.split_once('/')
			.map_or((text, None), |(address, prefix)| (address, Some(prefix)));
		let address: IpAddr = address.parse().map_err(|_| invalid())?;
		// Addresses of clients are compared in the short form.
		if address.to_canonical() != address {
			return Err(invalid());
		}
		let bits = if address.is_ipv4() { 32 } else { 128 };
		let prefix = match prefix {
			Some(prefix) => prefix.parse().map_err(|_| invalid())?,
			None => bits,
		};
		if prefix > bits {
			return Err(invalid());
		}
		Ok(Self { address, prefix })
	}
}

#[derive(Clone, Copy)]
struct KnownAddress(IpAddr);

/// Middleware that finds out the client's address, for [`ClientAddress`] and [`limit_address`].
///
/// Serve the application with `into_make_service_with_connect_info::<SocketAddr>()`. Without it, every
/// request gets 500: limits that silently do not work would be worse.
pub async fn client_address(
	State(proxies): State<TrustedProxies>,
	request: Request,
	next: Next,
) -> Response {
	let (mut parts, body) = request.into_parts();
	let peer = ConnectInfo::<SocketAddr>::from_request_parts(&mut parts, &()).await;
	let Ok(ConnectInfo(peer)) = peer else {
		return UnknownAddress.into_response();
	};
	let client = proxies.client(peer.ip(), &parts.headers);
	parts.extensions.insert(KnownAddress(client));
	next.run(Request::from_parts(parts, body)).await
}

/// Extracts the client's address. Needs the middleware [`client_address()`], or answers 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddress {
	type Rejection = UnknownAddress;

	fn from_request_parts(
		parts: &mut Parts,
		_: &S,
	) -> impl Future<Output = Result<Self, UnknownAddress>> + Send {
		let known = parts.extensions.get::<KnownAddress>();
		ready(known.map(|known| Self(known.0)).ok_or(UnknownAddress))
	}
}

/// The application was set up without a way to know the client's address: 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownAddress;

impl IntoResponse for UnknownAddress {
	fn into_response(self) -> Response {
		(StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
	}
}

/// The state of [`limit_address`]: what is counted, and how much is allowed.
#[derive(Debug, Clone)]
pub struct AddressLimit<L> {
	limiter: L,
	action: LimitedAction,
	limits: ActionLimits,
}

impl<L: RateLimiter> AddressLimit<L> {
	/// Uses `limits.address`, and **lets everything through if that is `None`**. The other limits need
	/// the account, so the handler applies them with [`ActionLimits::acquire_account`].
	pub fn new(limiter: L, action: LimitedAction, limits: ActionLimits) -> Self {
		Self {
			limiter,
			action,
			limits,
		}
	}

	/// See [`ActionLimits::suggested`], which has a limit by address for every action.
	///
	/// For [`PasswordChange`](LimitedAction::PasswordChange) and
	/// [`EmailChange`](LimitedAction::EmailChange), prefer [`ActionLimits::acquire_account`] in the
	/// handler, with the ID of the session for the password and of the user for the address. This one adds up everyone in an office or a mobile network, so a
	/// signed-in user there can use it up for the others. It counts only requests with a session: see
	/// [`limit_address`].
	pub fn suggested(limiter: L, action: LimitedAction) -> Self {
		Self::new(limiter, action, ActionLimits::suggested(action))
	}
}

/// Middleware that answers 429 if one address sends too many requests. Add it with `route_layer`,
/// after the routes it is for, and [`client_address()`] outside it.
///
/// For [`PasswordChange`](LimitedAction::PasswordChange) and
/// [`EmailChange`](LimitedAction::EmailChange), it also has to be **inside**
/// [`authenticate`](crate::web::auth::authenticate) or
/// [`authenticate_with`](crate::web::auth::authenticate_with). It answers 401 to a request without a
/// valid session, and does not count it. Otherwise strangers at the same address, or a foreign site in
/// the user's own browser, could use up the limit and keep the user from changing the password. In the
/// wrong order, nobody gets through. With sessions of your own, use [`ActionLimits::acquire_address`].
pub async fn limit_address<L: RateLimiter>(
	State(limit): State<AddressLimit<L>>,
	ClientAddress(address): ClientAddress,
	request: Request,
	next: Next,
) -> Response {
	let for_users = matches!(
		limit.action,
		LimitedAction::PasswordChange | LimitedAction::EmailChange
	);
	if for_users && !has_session(&request) {
		return Unauthenticated.into_response();
	}
	let decision = limit
		.limits
		.acquire_address(&limit.limiter, limit.action, address)
		.await;
	match TooManyRequests::check(decision) {
		Ok(()) => next.run(request).await,
		Err(refusal) => refusal.into_response(),
	}
}

/// The response to a request over a limit: 429, with the time to wait.
///
/// It is the same whether or not an account exists, as long as the limit is checked before looking
/// for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyRequests {
	pub retry_after: Duration,
}

impl TooManyRequests {
	/// # Errors
	/// Returns the response to send if the use was not allowed.
	pub fn check(decision: Decision) -> Result<(), Self> {
		match decision {
			Decision::Allowed => Ok(()),
			Decision::Limited { retry_after } => Err(Self { retry_after }),
		}
	}
}

impl IntoResponse for TooManyRequests {
	fn into_response(self) -> Response {
		// Rounded up: a client that comes back in time must not be refused again.
		let seconds = self.retry_after.as_nanos().div_ceil(1_000_000_000).max(1);
		(
			StatusCode::TOO_MANY_REQUESTS,
			[(RETRY_AFTER, seconds.to_string())],
			"too many requests",
		)
			.into_response()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn ip(text: &str) -> IpAddr {
		text.parse().unwrap()
	}

	#[test]
	fn a_forged_header_does_not_change_the_address() {
		let direct = TrustedProxies::none();
		let behind = TrustedProxies::new(["10.0.0.0/8", "2001:db8::1", "192.0.2.7"]).unwrap();
		let client = |proxies: &TrustedProxies, peer: &str, headers: &[&str]| {
			let mut map = HeaderMap::new();
			for value in headers {
				map.append("x-forwarded-for", value.parse().unwrap());
			}
			proxies.client(ip(peer), &map)
		};
		let (own, forged) = (ip("203.0.113.5"), "198.51.100.1");
		// Not from a proxy, so the header does not count.
		assert_eq!(client(&direct, "203.0.113.5", &[forged]), own);
		assert_eq!(client(&behind, "203.0.113.5", &[forged]), own);
		assert_eq!(client(&direct, "10.0.0.1", &[forged]), ip("10.0.0.1"));
		// The proxy adds the real one at the end.
		for headers in [
			&["203.0.113.5"][..],
			&["198.51.100.1, 203.0.113.5"],
			&["198.51.100.1", "203.0.113.5"],
			&["198.51.100.1, 203.0.113.5,10.9.9.9", "192.0.2.7"],
			&["10.0.0.2, 198.51.100.1, 203.0.113.5"],
			&["198.51.100.1, 203.0.113.5:4711"],
			&["198.51.100.1, ::ffff:203.0.113.5"],
		] {
			assert_eq!(client(&behind, "10.0.0.1", headers), own, "{headers:?}");
			assert_eq!(client(&behind, "::ffff:10.0.0.1", headers), own);
			assert_eq!(client(&behind, "2001:db8::1", headers), own);
		}
		assert_eq!(
			client(&behind, "10.0.0.1", &["x, [2001:db8::2]:80"]),
			ip("2001:db8::2")
		);
		// Unreadable or missing: the nearest one that is known.
		for headers in [
			&[][..],
			&[""],
			&["198.51.100.1, unknown"],
			&["198.51.100.1,"],
		] {
			assert_eq!(client(&behind, "10.0.0.1", headers), ip("10.0.0.1"));
		}
		assert_eq!(
			client(&behind, "10.0.0.1", &["10.0.0.3, 10.0.0.2"]),
			ip("10.0.0.3")
		);
	}

	#[test]
	fn networks_match_by_their_prefix() {
		let contains = |network: &str, address: &str| {
			let proxies = TrustedProxies::new([network]).unwrap();
			proxies.contains(ip(address))
		};
		for (network, address, expected) in [
			("10.1.0.0/16", "10.1.255.255", true),
			("10.1.2.3/16", "10.1.0.0", true),
			("10.1.0.0/16", "10.2.0.0", false),
			("10.0.0.1", "10.0.0.1", true),
			("10.0.0.1", "10.0.0.2", false),
			("0.0.0.0/0", "255.0.0.1", true),
			("0.0.0.0/0", "::1", false),
			("::/0", "ffff::", true),
			("fd00::/8", "fdff::1", true),
			("fd00::/8", "fe00::1", false),
			("::1", "::1", true),
		] {
			assert_eq!(contains(network, address), expected, "{network} {address}");
		}
		for wrong in [
			"",
			"proxy",
			"10.0.0.0/33",
			"10.0.0.0/",
			"10.0.0.0/-1",
			"::/129",
			"::ffff:10.0.0.1",
		] {
			assert!(TrustedProxies::new([wrong]).is_err(), "{wrong}");
		}
	}

	#[test]
	fn the_time_to_wait_is_rounded_up() {
		for (nanos, seconds) in [(1, "1"), (1_000_000_000, "1"), (1_000_000_001, "2")] {
			let retry_after = Duration::from_nanos(nanos);
			let response = TooManyRequests { retry_after }.into_response();
			assert_eq!(response.status(), 429);
			assert_eq!(response.headers()[RETRY_AFTER], seconds);
		}
	}
}
