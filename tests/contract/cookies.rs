//! Sessions in cookies: what signs a browser in, and which requests other sites cannot make.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::State;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Form, Router};
use axum_identity::web::auth::{
	AuthenticatedUser, BearerToken, SessionToken, SessionTransport, authenticate_with,
};
use axum_identity::web::csrf::{CookieSessions, csrf_token};
use axum_identity::web::limit::{
	AddressLimit, ClientAddress, TooManyRequests, TrustedProxies, client_address, limit_address,
};
use axum_identity::{
	ActionLimits, AuthMethod, InMemoryRateLimiter, LimitedAction, SessionStart, SignInResult,
	TIdentityManager, UserAccount,
};
use tower::ServiceExt;

use crate::common::{OTHER_PASSWORD, PASSWORD, SignIn, db, migrated, sign_in};

const ORIGIN: &str = "https://app.example.com";
const PARTNER: &str = "https://partner.example.com";

type Headers<'a> = &'a [(&'a str, &'a str)];

#[derive(Clone)]
struct App {
	sign_in: SignIn,
	browsers: CookieSessions,
	/// How many handlers ran.
	ran: Arc<AtomicUsize>,
}

/// Signs in as the user in the body, as a sign-in form would.
async fn login(State(app): State<App>, old: Option<SessionToken>, name: String) -> Response {
	app.ran.fetch_add(1, Ordering::SeqCst);
	let attempt = app.sign_in.authenticate(&name, PASSWORD, true).await;
	let attempt = attempt.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
	let start = SessionStart::new([AuthMethod::Password]);
	let user = attempt.user.unwrap();
	let token = app.sign_in.create_session_with(&user, start).await.unwrap();
	if let Some(SessionToken(old)) = old {
		app.sign_in.revoke_session(old.expose()).await.unwrap();
	}
	(app.browsers.cookie().cookie(&token), "signed in").into_response()
}

async fn whoami(State(app): State<App>, user: Option<AuthenticatedUser>) -> String {
	app.ran.fetch_add(1, Ordering::SeqCst);
	user.map_or("nobody".into(), |AuthenticatedUser(user)| {
		user.user_name().unwrap().into()
	})
}

async fn form(
	user: Option<AuthenticatedUser>,
	Form(fields): Form<Vec<(String, String)>>,
) -> String {
	let user = user.map_or("nobody".into(), |AuthenticatedUser(user)| user.id().clone());
	format!(
		"{}{}",
		user.len(),
		fields.last().map_or("", |field| &field.1)
	)
}

async fn token(token: Option<SessionToken>) -> String {
	token.map_or("none".into(), |SessionToken(token)| token.expose().into())
}

async fn bearer(BearerToken(token): BearerToken) -> String {
	token.expose().into()
}

async fn print(headers: HeaderMap) -> String {
	format!("{headers:?}")
}

fn app(
	sign_in: &SignIn,
	transport: impl FnOnce(CookieSessions) -> SessionTransport,
	browsers: CookieSessions,
) -> (Router, Arc<AtomicUsize>) {
	let ran = Arc::<AtomicUsize>::default();
	let state = App {
		sign_in: sign_in.clone(),
		browsers: browsers.clone(),
		ran: ran.clone(),
	};
	let layer = (sign_in.clone(), transport(browsers));
	let app = Router::new()
		.route("/login", post(login))
		.route("/who", any(whoami))
		.route("/form", post(form))
		.route("/token", get(token))
		.route("/bearer", get(bearer))
		.route("/print", get(print))
		.layer(from_fn_with_state(layer, authenticate_with::<SignIn>))
		.with_state(state);
	(app, ran)
}

fn browsers() -> CookieSessions {
	CookieSessions::new(ORIGIN).unwrap()
}

async fn send(
	app: &Router,
	method: &str,
	path: &str,
	headers: Headers<'_>,
	body: &str,
) -> Response {
	let mut request = Request::builder().method(method).uri(path);
	for (name, value) in headers {
		request = request.header(*name, *value);
	}
	let request = request.body(Body::from(body.to_owned())).unwrap();
	app.clone().oneshot(request).await.unwrap()
}

async fn text(response: Response) -> (u16, String) {
	let status = response.status().as_u16();
	let body = axum::body::to_bytes(response.into_body(), 4096).await;
	(status, String::from_utf8(body.unwrap().to_vec()).unwrap())
}

async fn call(app: &Router, method: &str, path: &str, headers: Headers<'_>) -> (u16, String) {
	text(send(app, method, path, headers, "").await).await
}

async fn register(sign_in: &SignIn, name: &str) -> (UserAccount<String>, String) {
	let mut user = UserAccount::<String>::create(name);
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	let token = sign_in.create_session(&user).await.unwrap();
	(user, token.expose().to_owned())
}

fn cookie(token: &str) -> String {
	format!("__Host-session={token}")
}

/// The token in the `Set-Cookie` header of a sign-in.
fn new_token(response: &Response) -> String {
	let value = response.headers()[SET_COOKIE].to_str().unwrap();
	let token = value.strip_prefix("__Host-session=").unwrap();
	let (token, attributes) = token.split_once(';').unwrap();
	assert_eq!(attributes, " Path=/; HttpOnly; Secure; SameSite=Lax");
	assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
	token.to_owned()
}

#[tokio::test]
async fn a_token_counts_only_where_the_transport_expects_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, alice) = register(&sign_in, "alice").await;
	let (_, bob) = register(&sign_in, "bob").await;
	let (alices, wrong) = (cookie(&alice), cookie("wrong"));
	let bobs = format!("Bearer {bob}");
	let twice = format!("{alices}; {}", cookie(&bob));
	let c = COOKIE.as_str();
	let a = AUTHORIZATION.as_str();
	let (only_bearer, _) = app(&sign_in, |_| SessionTransport::Bearer, browsers());
	let (only_cookie, _) = app(&sign_in, SessionTransport::Cookie, browsers());
	let (both, _) = app(&sign_in, SessionTransport::Both, browsers());
	let cases: [(Headers<'_>, [&str; 3]); 11] = [
		(&[], ["nobody", "nobody", "nobody"]),
		(&[(c, &alices)], ["nobody", "alice", "alice"]),
		(&[(c, &wrong)], ["nobody", "nobody", "nobody"]),
		(&[(a, &bobs)], ["bob", "nobody", "bob"]),
		// With a `Bearer` token, right or wrong, the cookie does not count.
		(&[(c, &alices), (a, &bobs)], ["bob", "nobody", "bob"]),
		(&[(c, &alices), (a, "Bearer x")], ["nobody"; 3]),
		(&[(c, &alices), (a, "bearer")], ["nobody"; 3]),
		(&[(c, &alices), (a, "Basic x"), (a, &bobs)], ["nobody"; 3]),
		// A browser may add this by itself.
		(
			&[(c, &alices), (a, "Basic x")],
			["nobody", "alice", "alice"],
		),
		// One of two may be planted.
		(&[(c, &twice)], ["nobody"; 3]),
		(&[(c, &alices), (c, &alices)], ["nobody"; 3]),
	];
	for (headers, expected) in cases {
		for (app, expected) in [&only_bearer, &only_cookie, &both]
			.into_iter()
			.zip(expected)
		{
			let answer = call(app, "GET", "/who", headers).await;
			assert_eq!(answer, (200, expected.into()), "{headers:?}");
		}
	}

	assert_eq!(call(&both, "GET", "/token", &[(c, &alices)]).await.1, alice);
	assert_eq!(call(&both, "GET", "/token", &[(a, &bobs)]).await.1, bob);
	assert_eq!(call(&both, "GET", "/token", &[(c, &twice)]).await.1, "none");
	assert_eq!(call(&both, "GET", "/bearer", &[(c, &alices)]).await.0, 401);
	let (_, printed) = call(&both, "GET", "/print", &[(c, &alices)]).await;
	assert!(printed.contains("cookie") && !printed.contains(&alice));
}

#[tokio::test]
async fn requests_from_other_sites_are_refused_before_the_handler_runs() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, alice) = register(&sign_in, "alice").await;
	let trusting = browsers().trust_origin(PARTNER).unwrap();
	let (app, ran) = app(&sign_in, SessionTransport::Both, trusting);
	let alices = cookie(&alice);
	let foreign = "https://evil.example";
	let sibling = "https://other.example.com";
	let cases = [
		(Some("same-origin"), Some(ORIGIN), true),
		(Some("same-origin"), None, true),
		(Some("none"), None, true),
		(Some("same-site"), Some(sibling), false),
		(Some("same-site"), Some(PARTNER), true),
		(Some("same-site"), None, false),
		// The own origin, but not over the same scheme or not directly.
		(Some("same-site"), Some(ORIGIN), false),
		(Some("cross-site"), Some(foreign), false),
		(Some("cross-site"), Some(PARTNER), true),
		(Some("cross-site"), Some("null"), false),
		(Some("cross-site"), None, false),
		(Some("unknown"), Some(ORIGIN), false),
		(Some(""), None, false),
		(None, Some(ORIGIN), true),
		(None, Some(PARTNER), true),
		(None, Some(foreign), false),
		(None, Some(sibling), false),
		(None, Some("null"), false),
		(None, Some(""), false),
		(None, Some("http://app.example.com"), false),
		(None, Some("https://app.example.com:8443"), false),
		(None, Some("https://app.example.com.evil.example"), false),
		(None, None, false),
	];
	for (site, origin, allowed) in cases {
		let mut headers = Vec::new();
		headers.extend(site.map(|site| ("sec-fetch-site", site)));
		headers.extend(origin.map(|origin| ("origin", origin)));
		for signed_in in [true, false] {
			let mut headers = headers.clone();
			if signed_in {
				headers.push(("cookie", &alices));
			}
			for method in [
				"POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE", "PURGE",
			] {
				let before = ran.load(Ordering::SeqCst);
				let (status, body) = call(&app, method, "/who", &headers).await;
				let ran = ran.load(Ordering::SeqCst) > before;
				assert_eq!(ran, allowed, "{method} {headers:?}: {status} {body}");
				if !allowed {
					assert_eq!((status, body.as_str()), (403, "request from another site"));
				}
			}
			// These must not change anything, so they are not checked.
			for method in ["GET", "HEAD", "OPTIONS"] {
				assert_eq!(call(&app, method, "/who", &headers).await.0, 200);
			}
			let mut socket = headers.clone();
			socket.push(("upgrade", "WebSocket"));
			let (status, _) = call(&app, "GET", "/who", &socket).await;
			assert_eq!(status == 200, allowed, "WebSocket {headers:?}");
		}
		// A sign-in needs no session, but the same proof.
		let response = send(&app, "POST", "/login", &headers, "alice").await;
		assert_eq!(response.headers().contains_key(SET_COOKIE), allowed);
	}
	// Two of a header are ambiguous.
	for headers in [
		[("origin", ORIGIN), ("origin", ORIGIN)],
		[
			("sec-fetch-site", "same-origin"),
			("sec-fetch-site", "cross-site"),
		],
	] {
		assert_eq!(call(&app, "POST", "/who", &headers).await.0, 403);
	}
	// No browser adds a `Bearer` token by itself. The cookie does not count then.
	let bearer = [
		("authorization", "Bearer x"),
		("cookie", &alices),
		("origin", foreign),
	];
	assert_eq!(
		call(&app, "POST", "/who", &bearer).await,
		(200, "nobody".into())
	);
	let basic = [
		("authorization", "Basic x"),
		("cookie", &alices),
		("origin", foreign),
	];
	assert_eq!(call(&app, "POST", "/who", &basic).await.0, 403);
}

#[tokio::test]
async fn clients_that_are_not_browsers_get_no_cookie() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, alice) = register(&sign_in, "alice").await;
	let (app, _) = app(
		&sign_in,
		SessionTransport::Both,
		browsers().allow_clients_without_origin(),
	);
	assert_eq!(
		call(&app, "POST", "/who", &[]).await,
		(200, "nobody".into())
	);
	let alices = cookie(&alice);
	assert_eq!(
		call(&app, "POST", "/who", &[("cookie", &alices)]).await.0,
		403
	);
	let twice = format!("{alices}; {alices}");
	assert_eq!(
		call(&app, "POST", "/who", &[("cookie", &twice)]).await.0,
		403
	);
	let foreign = [("origin", "https://evil.example")];
	assert_eq!(call(&app, "POST", "/who", &foreign).await.0, 403);
	let response = send(&app, "POST", "/login", &[], "alice").await;
	assert!(!response.headers().contains_key(SET_COOKIE));
	assert_eq!(text(response).await.0, 403);
	let response = send(&app, "POST", "/login", &[("origin", ORIGIN)], "alice").await;
	new_token(&response);
}

#[tokio::test]
async fn a_signed_in_browser_needs_a_csrf_token_if_the_host_asks_for_it() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, _) = register(&sign_in, "alice").await;
	let (strict, _) = app(
		&sign_in,
		SessionTransport::Both,
		browsers().require_csrf_token(),
	);
	let session = sign_in.create_session(&alice).await.unwrap();
	let other = sign_in.create_session(&alice).await.unwrap();
	let (good, foreign) = (csrf_token(&session), csrf_token(&other));
	let alices = cookie(session.expose());
	let own = [("cookie", alices.as_str()), ("origin", ORIGIN)];
	let with = |header: &'static str, value| {
		let mut headers = own.to_vec();
		headers.push((header, value));
		headers
	};
	assert_eq!(call(&strict, "POST", "/who", &own).await.0, 403);
	for wrong in ["", "x", foreign.as_str(), session.expose()] {
		let headers = with("x-csrf-token", wrong);
		assert_eq!(call(&strict, "POST", "/who", &headers).await.0, 403);
	}
	let headers = with("x-csrf-token", &good);
	assert_eq!(
		call(&strict, "POST", "/who", &headers).await,
		(200, "alice".into())
	);
	// The token does not replace the check of the origin.
	let evil = [
		("cookie", alices.as_str()),
		("origin", "https://evil.example"),
		("x-csrf-token", &good),
	];
	assert_eq!(call(&strict, "POST", "/who", &evil).await.0, 403);

	// In a form, which the handler still gets whole.
	let kind = CONTENT_TYPE.as_str();
	let encoded = "application/x-www-form-urlencoded; charset=utf-8";
	let post = async |kind_of_body, body: String| {
		let headers = with(kind, kind_of_body);
		text(send(&strict, "POST", "/form", &headers, &body).await).await
	};
	let expected = (200, format!("{}hello", alice.id.len()));
	let answer = post(encoded, format!("csrf_token={good}&text=hello")).await;
	assert_eq!(answer, expected);
	for (kind_of_body, body) in [
		(encoded, "text=hello".to_owned()),
		(encoded, format!("csrf_token={foreign}&text=hello")),
		(encoded, format!("xcsrf_token={good}")),
		// The first one counts, for this check and for most readers.
		(encoded, format!("csrf_token=x&csrf_token={good}")),
		("text/plain", format!("csrf_token={good}")),
	] {
		assert_eq!(post(kind_of_body, body).await.0, 403);
	}
	// With a wrong token, so that the answer cannot come from the limit of the handler.
	let large = format!("{}&csrf_token={foreign}", "x".repeat(3 * 1024 * 1024));
	assert_eq!(post(encoded, large).await.0, 413);

	// Not needed for reading, by a client with a `Bearer` token, or without a valid session.
	assert_eq!(call(&strict, "GET", "/who", &own).await.1, "alice");
	let bearer = format!("Bearer {}", session.expose());
	let headers = [("authorization", bearer.as_str())];
	assert_eq!(call(&strict, "POST", "/who", &headers).await.1, "alice");
	let socket = with("upgrade", "websocket");
	assert_eq!(call(&strict, "GET", "/who", &socket).await.1, "alice");
	let dead = [("cookie", "__Host-session=dead"), ("origin", ORIGIN)];
	assert_eq!(
		call(&strict, "POST", "/who", &dead).await,
		(200, "nobody".into())
	);
	new_token(&send(&strict, "POST", "/login", &dead, "alice").await);
}

#[tokio::test]
async fn every_new_token_replaces_the_old_one() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	register(&sign_in, "alice").await;
	let (mallory, planted) = register(&sign_in, "mallory").await;
	let (app, _) = app(&sign_in, SessionTransport::Cookie, browsers());
	let who = async |token: &str| {
		let cookie = cookie(token);
		call(&app, "GET", "/who", &[("cookie", &cookie)]).await.1
	};
	// A cookie that was there before the sign-in is worthless afterwards.
	let before = cookie(&planted);
	let headers = [("cookie", before.as_str()), ("origin", ORIGIN)];
	let first = new_token(&send(&app, "POST", "/login", &headers, "alice").await);
	assert_ne!(first, planted);
	assert_eq!(who(&first).await, "alice");
	assert_eq!(who(&planted).await, "nobody");
	assert_eq!(sign_in.list_sessions(&mallory.id).await.unwrap(), []);

	let second = sign_in.confirm_password(&first, PASSWORD).await.unwrap();
	let third = sign_in
		.change_password(second.expose(), PASSWORD, OTHER_PASSWORD)
		.await
		.unwrap();
	assert_eq!(who(third.expose()).await, "alice");
	for old in [first.as_str(), second.expose()] {
		assert_eq!(who(old).await, "nobody");
	}
}

#[tokio::test]
async fn a_failed_check_is_a_server_error_for_cookies_too() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let (app, ran) = app(&sign_in, SessionTransport::Cookie, browsers());
	db.pool.close().await;
	let cookie = cookie(&token);
	let answer = call(&app, "GET", "/who", &[("cookie", &cookie)]).await;
	assert_eq!(answer, (500, "internal server error".into()));
	assert_eq!(ran.load(Ordering::SeqCst), 0);
}

/// A shared cache must not keep what belongs to one user, unless the route knows better.
#[tokio::test]
async fn answers_to_a_signed_in_browser_stay_out_of_caches() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let public = || async { ([(CACHE_CONTROL, "public, max-age=60")], "logo") };
	let transport = SessionTransport::Both(browsers());
	let app = Router::new()
		.route("/", any(|| async { "page" }))
		.route("/logo", any(public))
		.layer(from_fn_with_state(
			(sign_in, transport),
			authenticate_with::<SignIn>,
		));
	let cookie = cookie(&token);
	let bearer = format!("Bearer {token}");
	for (path, header, expected) in [
		("/", ("cookie", cookie.as_str()), Some("no-store")),
		("/logo", ("cookie", &cookie), Some("public, max-age=60")),
		("/", ("cookie", "__Host-session=wrong"), None),
		("/", ("authorization", &bearer), None),
	] {
		let response = send(&app, "GET", path, &[header], "").await;
		let given = response.headers().get(CACHE_CONTROL);
		assert_eq!(given.map(|value| value.to_str().unwrap()), expected);
	}
}

/// Someone puts one layer around another. What the outer one found must not count for the inner one.
#[tokio::test]
async fn an_inner_layer_forgets_what_an_outer_one_found() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let (inner, _) = app(&sign_in, |_| SessionTransport::Bearer, browsers());
	let transport = SessionTransport::Cookie(browsers());
	let nested = inner.layer(from_fn_with_state(
		(sign_in, transport),
		authenticate_with::<SignIn>,
	));
	let cookie = cookie(&token);
	for (path, answer) in [("/who", "nobody"), ("/token", "none")] {
		let given = call(&nested, "GET", path, &[("cookie", &cookie)]).await;
		assert_eq!(given, (200, answer.into()));
	}
}

#[derive(Clone)]
struct Limited {
	sign_in: SignIn,
	limiter: InMemoryRateLimiter,
}

async fn limited_login(
	State(state): State<Limited>,
	ClientAddress(address): ClientAddress,
	name: String,
) -> Response {
	let action = LimitedAction::SignIn;
	let limits = ActionLimits::suggested(action);
	let decision = limits.acquire_account(&state.limiter, action, address, &name);
	if let Err(refusal) = TooManyRequests::check(decision.await) {
		return refusal.into_response();
	}
	match state.sign_in.authenticate(&name, "wrong", true).await {
		Ok(attempt) => {
			assert_eq!(attempt.result, SignInResult::InvalidCredentials);
			StatusCode::UNAUTHORIZED.into_response()
		}
		Err(error) => error.into_response(),
	}
}

#[tokio::test]
async fn a_limited_sign_in_asks_no_database_and_tells_nothing() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	register(&sign_in, "alice").await;
	let limiter = InMemoryRateLimiter::default();
	let limit = AddressLimit::suggested(limiter.clone(), LimitedAction::SignIn);
	let routes = Router::new()
		.route("/login", post(limited_login))
		.route_layer(from_fn_with_state(
			limit,
			limit_address::<InMemoryRateLimiter>,
		))
		.with_state(Limited { sign_in, limiter });
	let without_address = routes.clone();
	let proxies = TrustedProxies::new(["10.0.0.1"]).unwrap();
	let app = routes.layer(from_fn_with_state(proxies, client_address));
	let from = |peer: [u8; 4]| {
		let peer = SocketAddr::from((peer, 4711));
		app.clone().layer(MockConnectInfo(peer))
	};
	let login = async |app: &Router, name: &str, forwarded: &str| {
		let headers = [("x-forwarded-for", forwarded)];
		let response = send(app, "POST", "/login", &headers, name).await;
		let retry = response.headers().get("retry-after").cloned();
		assert_eq!(retry.is_some(), response.status() == 429);
		text(response).await
	};
	let direct = from([192, 0, 2, 1]);
	let mut answers = Vec::new();
	for name in ["alice", "nobody"] {
		let mut statuses = Vec::new();
		for i in 0..12 {
			// A new forged address each time does not help.
			statuses.push(login(&direct, name, &format!("198.51.100.{i}")).await);
		}
		answers.push(statuses);
	}
	assert_eq!(answers[0], answers[1]);
	let statuses: Vec<_> = answers[0].iter().map(|answer| answer.0).collect();
	assert_eq!(statuses, [vec![401; 10], vec![429; 2]].concat());

	// Refused without the database, while an attempt within the limit needs it.
	db.pool.close().await;
	assert_eq!(login(&direct, " ALICE", "x").await.0, 429);
	assert_eq!(login(&direct, "carol", "x").await.0, 500);
	// The limit of the address, whatever the name. 26 requests were counted so far.
	for i in 0..40 {
		let (status, _) = login(&direct, &format!("user{i}"), "x").await;
		assert_eq!(status, if i < 34 { 500 } else { 429 }, "{i}");
	}
	// Behind the listed proxy, the address that it reports counts.
	let proxy = from([10, 0, 0, 1]);
	assert_eq!(login(&proxy, "x", "198.51.100.1, 192.0.2.1").await.0, 429);
	assert_eq!(login(&proxy, "x", "192.0.2.1, 198.51.100.1").await.0, 500);

	// Without an address, nothing works, rather than without a limit.
	for app in [&app, &without_address] {
		let answer = login(app, "alice", "x").await;
		assert_eq!(answer, (500, "internal server error".into()));
	}
}

/// The search for the CSRF token reads the body before the handler and its limit.
#[tokio::test]
async fn a_form_is_not_read_beyond_the_limit_of_the_host() {
	use axum::extract::DefaultBodyLimit;
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (alice, _) = register(&sign_in, "alice").await;
	let options = browsers().require_csrf_token();
	let (app, _) = app(&sign_in, SessionTransport::Cookie, options);
	let session = sign_in.create_session(&alice).await.unwrap();
	let alices = cookie(session.expose());
	let headers = [
		("cookie", alices.as_str()),
		("origin", ORIGIN),
		("content-type", "application/x-www-form-urlencoded"),
	];
	let post = async |app: &Router, body: &str| {
		text(send(app, "POST", "/form", &headers, body).await).await
	};
	// Without a token, a form that was read to its end gives 403.
	let form = |length| "x".repeat(length);
	let small = app.clone().layer(DefaultBodyLimit::max(8 * 1024));
	assert_eq!(post(&small, &form(8 * 1024)).await.0, 403);
	assert_eq!(post(&small, &form(8 * 1024 + 1)).await.0, 413);
	// If the host has none, or lifts it, there still is one here.
	let most = 2 * 1024 * 1024;
	for app in [app.clone(), app.layer(DefaultBodyLimit::disable())] {
		assert_eq!(post(&app, &form(most)).await.0, 403);
		assert_eq!(post(&app, &form(most + 1)).await.0, 413);
	}
	// One that fits still arrives.
	let body = format!("csrf_token={}&text=hello", csrf_token(&session));
	let answer = post(&small, &body).await;
	assert_eq!(answer, (200, format!("{}hello", alice.id.len())));
}

/// A route with the suggested limit by address, for requests that all come from one.
fn one_address(sign_in: &SignIn, action: LimitedAction, limit_inside: bool) -> Router {
	let limit = AddressLimit::suggested(InMemoryRateLimiter::default(), action);
	let limit = from_fn_with_state(limit, limit_address::<InMemoryRateLimiter>);
	let state = (sign_in.clone(), SessionTransport::Cookie(browsers()));
	let sessions = from_fn_with_state(state, authenticate_with::<SignIn>);
	let routes = Router::new().route("/", post(async || "done"));
	let routes = if limit_inside {
		routes.route_layer(limit).layer(sessions)
	} else {
		routes.layer(sessions).layer(limit)
	};
	routes
		.layer(from_fn_with_state(TrustedProxies::none(), client_address))
		.layer(MockConnectInfo(SocketAddr::from(([192, 0, 2, 1], 4711))))
}

/// RT-651: strangers in the same office, or a foreign site in the user's browser.
#[tokio::test]
async fn only_requests_with_a_session_use_up_the_limit_for_password_and_email_changes() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let alices = cookie(&token);
	let wrong = cookie("wrong");
	let own = [("cookie", alices.as_str()), ("origin", ORIGIN)];
	for action in [LimitedAction::PasswordChange, LimitedAction::EmailChange] {
		let app = one_address(&sign_in, action, true);
		for _ in 0..70 {
			for (headers, status) in [
				(&[("origin", ORIGIN)][..], 401),
				(&[("origin", ORIGIN), ("cookie", &wrong)], 401),
				(
					&[("origin", "https://evil.example"), ("cookie", &alices)],
					403,
				),
			] {
				assert_eq!(call(&app, "POST", "/", headers).await.0, status);
			}
		}
		assert_eq!(call(&app, "POST", "/", &own).await.0, 200, "{action:?}");
		// In the wrong order it does not work at all, so nobody runs it like that.
		let app = one_address(&sign_in, action, false);
		assert_eq!(call(&app, "POST", "/", &own).await.0, 401, "{action:?}");
	}
	// Whoever is not signed in yet still counts for the others.
	let app = one_address(&sign_in, LimitedAction::SignIn, false);
	assert_eq!(call(&app, "POST", "/", &own).await.0, 200);
}

#[tokio::test]
async fn the_suggested_address_limit_limits_every_action() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let (_, token) = register(&sign_in, "alice").await;
	let session = cookie(&token);
	for action in [
		LimitedAction::SignIn,
		LimitedAction::Registration,
		LimitedAction::EmailConfirmation,
		LimitedAction::PasswordResetRequest,
		LimitedAction::PasswordResetUse,
		LimitedAction::PasswordChange,
		LimitedAction::EmailChange,
		LimitedAction::SecondFactor,
	] {
		let app = one_address(&sign_in, action, true);
		let headers = [("cookie", session.as_str()), ("origin", ORIGIN)];
		let start = std::time::Instant::now();
		let mut allowed = 0;
		for _ in 0..200 {
			allowed += u64::from(call(&app, "POST", "/", &headers).await.0 == 200);
		}
		// On a slow machine some come back meanwhile: at most one in 5 seconds.
		let limit = 60 + start.elapsed().as_secs() / 5;
		assert!((1..=limit).contains(&allowed), "{action:?}: {allowed}");
	}
}
