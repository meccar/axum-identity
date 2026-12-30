//! See `docs/performance-benchmarks.md` on the branch `develop`.
//!
//! ```text
//! cargo run --release -- [--label NAME] [--seconds N] [--rounds N] [--only TEXT]... [--hashes N]
//!     [--connections N] [--no-ping] [URL]...
//! ```
//!
//! Each URL has to name an **empty** database, which this fills. Without one, only the measurements
//! without a database run.

#![allow(
	clippy::duplicate_mod,
	reason = "the workloads are compiled once for each database"
)]

mod measure;

#[path = "."]
mod sqlite {
	pub(crate) type Db = sqlx::Sqlite;
	#[path = "workloads.rs"]
	pub(crate) mod workloads;
}
#[path = "."]
mod postgres {
	pub(crate) type Db = sqlx::Postgres;
	#[path = "workloads.rs"]
	pub(crate) mod workloads;
}
#[path = "."]
mod mysql {
	pub(crate) type Db = sqlx::MySql;
	#[path = "workloads.rs"]
	pub(crate) mod workloads;
}

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum_identity::core::abstractions::PasswordHasher;
use axum_identity::web::auth::{AuthenticatedUser, authenticate, authorize};
use axum_identity::{
	Argon2PasswordHasher, BcryptPasswordHasher, IdentityError, LimitKey, LimitedAction, Policy,
	Principal, SessionAuthenticator, UserAccount, UserClaim, normalize_role_name,
};
use measure::{run, run_sync};
use tower::ServiceExt;

/// Finds the user in memory, so that only the middleware is measured.
#[derive(Clone)]
struct InMemory(Arc<Principal<String>>);

impl SessionAuthenticator for InMemory {
	type Id = String;
	type Error = Infallible;

	async fn authenticate_session(
		&self,
		_: &str,
	) -> Result<Option<Principal<String>>, IdentityError<Infallible>> {
		Ok(Some(Principal::clone(&self.0)))
	}
}

fn principal(roles: usize, claims: usize) -> Principal<String> {
	let mut user = UserAccount::<String>::create("alice");
	user.email = Some("alice@example.com".into());
	let claims = (0..claims).map(|n| {
		let mut claim = UserClaim::create(user.id.clone());
		claim.claim_type = Some(format!("claim-{n}"));
		claim.claim_value = Some("value".into());
		claim
	});
	let roles = (0..roles).map(|n| format!("role-{n}")).collect();
	Principal::new(&user, roles, claims.collect())
}

fn without_a_database() {
	let user = principal(3, 5);
	run_sync("normalize: ASCII name", || {
		normalize_role_name("alice@example.com")
	});
	run_sync("normalize: other name", || {
		normalize_role_name("j\u{f6}rg@example.com")
	});
	run_sync("policy: last of 3 roles", || user.has_role("role-2"));
	run_sync("policy: last of 5 claims", || {
		user.has_claim("claim-4", "value")
	});
	run_sync("principal: clone", || user.clone());
	let address = IpAddr::from([192, 0, 2, 1]);
	run_sync("rate limit: key", || {
		LimitKey::address_and_account(LimitedAction::SignIn, address, "alice@example.com")
	});
	let password = "correct horse battery";
	let argon = Argon2PasswordHasher::default();
	let hash = argon.hash_password(password).expect("hash");
	run_sync("argon2: hash", || argon.hash_password(password));
	run_sync("argon2: verify", || argon.verify_password(password, &hash));
	let bcrypt = BcryptPasswordHasher::default();
	let hash = bcrypt.hash_password(password).expect("hash");
	run_sync("bcrypt: hash", || bcrypt.hash_password(password));
	run_sync("bcrypt: verify, upgrade asked", || {
		argon.verify_password(password, &hash)
	});
}

async fn middleware() {
	let layer = |app: Router| {
		app.layer(from_fn_with_state(
			InMemory(Arc::new(principal(3, 5))),
			authenticate::<InMemory>,
		))
	};
	let me = get(|AuthenticatedUser(user): AuthenticatedUser| async move { user.id().clone() });
	let guarded = |policy: Policy<String>| {
		let route = Router::new().route("/", get(|| async { "" }));
		layer(route.route_layer(from_fn_with_state(policy, authorize::<String>)))
	};
	let bare = Router::new().route("/", get(|| async { "" }));
	for (workload, app, token) in [
		("web: no middleware", bare.clone(), true),
		("web: middleware, no token", layer(bare.clone()), false),
		("web: middleware", layer(bare), true),
		("web: extractor", layer(Router::new().route("/", me)), true),
		("web: role policy", guarded(Policy::role("role-2")), true),
		(
			"web: claim policy",
			guarded(Policy::claim("claim-4", "value")),
			true,
		),
		(
			"web: own policy",
			guarded(Policy::new(|user| user.claims().len() > 4)),
			true,
		),
	] {
		run("-", workload, 1, move |_, _| {
			let app = app.clone();
			async move {
				let mut request = Request::get("/");
				if token {
					request = request.header("authorization", "Bearer 0123456789abcdef");
				}
				let request = request.body(Body::empty()).unwrap();
				app.oneshot(request).await.unwrap().status().is_success()
			}
		})
		.await;
	}
}

#[tokio::main]
async fn main() {
	let mut settings = measure::Settings {
		seconds: 2.0,
		rounds: 3,
		filter: Vec::new(),
		label: "now".into(),
		hashes: None,
		connections: 10,
		no_ping: false,
	};
	let mut urls = Vec::new();
	let mut arguments = std::env::args().skip(1);
	while let Some(argument) = arguments.next() {
		let mut value = || arguments.next().expect("an option needs a value");
		match argument.as_str() {
			"--seconds" => settings.seconds = value().parse().expect("a number"),
			"--rounds" => settings.rounds = value().parse().expect("a number"),
			"--only" => settings.filter.push(value()),
			"--label" => settings.label = value(),
			"--hashes" => settings.hashes = Some(value().parse().expect("a number")),
			"--connections" => settings.connections = value().parse().expect("a number"),
			"--no-ping" => settings.no_ping = true,
			_ => urls.push(argument),
		}
	}
	measure::start(settings);
	if urls.is_empty() {
		without_a_database();
		middleware().await;
	}
	for url in urls {
		match url.split(':').next() {
			Some("sqlite") => sqlite::workloads::all("SQLite", &url).await,
			Some("postgres" | "postgresql") => {
				postgres::workloads::all("PostgreSQL", &url).await;
			}
			Some("mysql") => mysql::workloads::all("MySQL", &url).await,
			_ => panic!("unknown database"),
		}
	}
}
