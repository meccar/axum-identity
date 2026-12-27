//! What an application does with one database. Compiled once for each, with `super::Db`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::{Router, http::StatusCode};
use axum_identity::core::abstractions::PasswordHasher;
use axum_identity::core::abstractions::authorization_store::AuthorizationStore;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::infra::stores::user_claim_store::SqlUserClaimStore;
use axum_identity::infra::stores::user_role_store::SqlUserRoleStore;
use axum_identity::web::auth::{AuthenticatedUser, authenticate};
use axum_identity::{
	Argon2PasswordHasher, IdentityError, IdentityOptions, Role, SessionAuthenticator,
	SignInManager, SignInResult, TIdentityManager, UserAccount, UserAccountManager, UserClaim,
	UserRole, normalize_role_name,
};
use sqlx::Pool;
use sqlx::pool::PoolOptions;
use tokio::sync::Mutex;
use tower::ServiceExt;

use super::Db;
use crate::measure::{self, run, wanted};

type SignIn = SignInManager<String, SqlUserAccountStore<Db, String>>;

const PASSWORD: &str = "correct horse battery";
const OTHER: &str = "another horse battery";
const USERS: usize = 1000;
const ROLES: usize = 3;
const CLAIMS: usize = 5;
/// For passwords that change: one user for each worker.
const WORKERS: usize = 64;

struct World {
	sign_in: SignIn,
	pool: Pool<Db>,
	users: Vec<UserAccount<String>>,
	tokens: Vec<String>,
}

fn name(n: usize) -> String {
	format!("user-{n:06}")
}

/// Fills an empty database: users with roles, claims and a session each.
async fn prepare(url: &str) -> World {
	let pool = PoolOptions::<Db>::new()
		.max_connections(measure::settings().connections)
		.test_before_acquire(!measure::settings().no_ping)
		.connect(url)
		.await
		.expect("connect");
	axum_identity::migrate(&pool).await.expect("migrate");
	let store = SqlUserAccountStore::<Db, String>::new(pool.clone());
	let mut options = IdentityOptions::default();
	// So that failures are counted, but nobody is locked.
	options.lockout.max_failed_attempts = i32::MAX as _;
	if let Some(hashes) = measure::settings().hashes {
		options.hashing.max_concurrent = hashes;
	}
	let sign_in = SignInManager::new(
		UserAccountManager::new(store.clone()),
		Argon2PasswordHasher::default(),
		options,
	);
	let hash = Argon2PasswordHasher::default()
		.hash_password(PASSWORD)
		.expect("hash");
	let user = |n: usize| {
		let mut user = UserAccount::<String>::create(name(n));
		user.normalized_user_name = Some(name(n).to_uppercase());
		user.email = Some(format!("{}@example.com", name(n)));
		user.normalized_email = user.email.as_ref().map(|email| email.to_uppercase());
		user.password_hash = Some(hash.clone());
		user.lockout_enabled = true;
		user.security_stamp = Some(format!("stamp-{n}"));
		user.concurrency_stamp = Some(format!("change-{n}"));
		user
	};
	let mut users: Vec<_> = (0..USERS + WORKERS).map(user).collect();
	let mut locked = user(999_999);
	locked.lockout_end = Some(i64::MAX);
	users.push(locked);
	store.bulk_create(&users).await.expect("users");
	let roles: Vec<_> = (0..20)
		.map(|n| {
			let mut role = Role::<String>::create(format!("role-{n}"));
			role.normalized_name = role.name.as_deref().map(normalize_role_name);
			role
		})
		.collect();
	let role_store = SqlRoleStore::<Db, String>::new(pool.clone());
	role_store.bulk_create(&roles).await.expect("roles");
	let mut memberships = Vec::new();
	let mut claims = Vec::new();
	for (n, user) in users.iter().enumerate() {
		for i in 0..ROLES {
			memberships.push(UserRole::new(
				user.id.clone(),
				roles[(n + i) % 20].id.clone(),
			));
		}
		for i in 0..CLAIMS {
			let mut claim = UserClaim::create(user.id.clone());
			claim.claim_type = Some(format!("claim-{i}"));
			claim.claim_value = Some(format!("value {n}"));
			claims.push(claim);
		}
	}
	SqlUserRoleStore::<Db, String>::new(pool.clone())
		.bulk_create(&memberships)
		.await
		.expect("memberships");
	SqlUserClaimStore::<Db, String>::new(pool.clone())
		.bulk_create(&claims)
		.await
		.expect("claims");
	let mut tokens = Vec::new();
	for user in &users[..USERS + WORKERS] {
		let token = sign_in.create_session(user).await.expect("session");
		tokens.push(token.expose().to_owned());
	}
	World {
		sign_in,
		pool,
		users,
		tokens,
	}
}

pub(crate) async fn all(database: &'static str, url: &str) {
	let world = Arc::new(prepare(url).await);
	reads(database, &world).await;
	http(database, &world).await;
	passwords(database, &world).await;
	for burst in [50, 300, 600, 2000] {
		overload(database, &world, burst).await;
	}
	world.pool.close().await;
}

/// Runs a workload on [`World`] with several levels of concurrency.
macro_rules! measured {
	($database:expr, $world:expr, $name:expr, [$($level:expr),*], |$w:ident, $worker:ident, $n:ident| $work:expr) => {
		$({
			let world = $world.clone();
			run($database, $name, $level, move |$worker, $n| {
				let $w = world.clone();
				async move { let _ = ($worker, $n); $work }
			})
			.await;
		})*
	};
}

async fn reads(db: &'static str, world: &Arc<World>) {
	measured!(
		db,
		world,
		"session: check",
		[1, 10, 100],
		|w, _worker, n| {
			let found = w.sign_in.authenticate_session(&w.tokens[n % USERS]).await;
			found
				.unwrap()
				.is_some_and(|user| user.roles().len() == ROLES && user.claims().len() == CLAIMS)
		}
	);
	measured!(
		db,
		world,
		"session: unknown token",
		[10],
		|w, _worker, _n| {
			w.sign_in
				.authenticate_session("nothing")
				.await
				.unwrap()
				.is_none()
		}
	);
	measured!(db, world, "session: create", [1, 10], |w, _worker, n| {
		w.sign_in.create_session(&w.users[n % USERS]).await.is_ok()
	});
	measured!(
		db,
		world,
		"session: create and revoke",
		[10],
		|w, _worker, n| {
			let token = w.sign_in.create_session(&w.users[n % USERS]).await.unwrap();
			w.sign_in.revoke_session(token.expose()).await.unwrap()
		}
	);
	measured!(db, world, "user: by ID", [1, 10], |w, _worker, n| {
		let users = w.sign_in.identity_manager();
		users
			.find_by_id(&w.users[n % USERS].id)
			.await
			.unwrap()
			.is_some()
	});
	measured!(db, world, "user: by name", [10], |w, _worker, n| {
		let users = w.sign_in.identity_manager();
		users
			.find_by_name(&name(n % USERS))
			.await
			.unwrap()
			.is_some()
	});
	measured!(db, world, "user: by email", [10], |w, _worker, n| {
		let email = format!("{}@example.com", name(n % USERS));
		let users = w.sign_in.identity_manager();
		users.find_by_email(&email).await.unwrap().is_some()
	});
	measured!(db, world, "user: role names", [10], |w, _worker, n| {
		let store = w.sign_in.identity_manager().manager().store();
		store
			.find_role_names(&w.users[n % USERS].id)
			.await
			.unwrap()
			.len()
			== ROLES
	});
	measured!(db, world, "user: claims", [10], |w, _worker, n| {
		let store = w.sign_in.identity_manager().manager().store();
		store
			.find_claims(&w.users[n % USERS].id)
			.await
			.unwrap()
			.len()
			== CLAIMS
	});
}

async fn me(AuthenticatedUser(user): AuthenticatedUser) -> String {
	user.id().clone()
}

async fn http(db: &'static str, world: &Arc<World>) {
	let app = Router::new()
		.route("/me", get(me))
		.layer(from_fn_with_state(
			world.sign_in.clone(),
			authenticate::<SignIn>,
		));
	let state = Arc::new((app, world.clone()));
	for level in [1, 10] {
		let state = state.clone();
		run(db, "http: GET /me", level, move |_, n| {
			let state = state.clone();
			async move {
				let token = &state.1.tokens[n % USERS];
				let request = Request::get("/me")
					.header("authorization", format!("Bearer {token}"))
					.body(Body::empty())
					.unwrap();
				state.0.clone().oneshot(request).await.unwrap().status() == StatusCode::OK
			}
		})
		.await;
	}
}

async fn passwords(db: &'static str, world: &Arc<World>) {
	measured!(
		db,
		world,
		"sign-in: right password",
		[1, 8, 32],
		|w, _worker, n| {
			let attempt = w
				.sign_in
				.authenticate(&name(n % USERS), PASSWORD, true)
				.await;
			attempt.unwrap().result == SignInResult::Success
		}
	);
	measured!(
		db,
		world,
		"sign-in: wrong password",
		[1, 8],
		|w, _worker, n| {
			let attempt = w
				.sign_in
				.authenticate(&name(n % USERS), "wrong", true)
				.await;
			attempt.unwrap().result == SignInResult::InvalidCredentials
		}
	);
	measured!(
		db,
		world,
		"sign-in: unknown user",
		[1, 8],
		|w, _worker, _n| {
			let attempt = w.sign_in.authenticate("nobody", "wrong", true).await;
			attempt.unwrap().result == SignInResult::InvalidCredentials
		}
	);
	measured!(
		db,
		world,
		"sign-in: locked user",
		[1, 8],
		|w, _worker, _n| {
			let attempt = w.sign_in.authenticate(&name(999_999), PASSWORD, true).await;
			attempt.unwrap().result == SignInResult::InvalidCredentials
		}
	);
	measured!(db, world, "register", [1, 8], |w, _worker, _n| {
		let mut user = UserAccount::<String>::create("");
		user.user_name = Some(user.id.clone());
		w.sign_in
			.identity_manager()
			.create(&mut user, PASSWORD)
			.await
			.is_ok()
	});
	// Each worker has a user and a session, whose token changes.
	let own = world.tokens[USERS..].iter();
	let own: Vec<_> = own.map(|token| Mutex::new((token.clone(), true))).collect();
	let own = Arc::new((world.clone(), own));
	for (workload, change) in [("password: confirm", false), ("password: change", true)] {
		for level in [1, 8] {
			let own = own.clone();
			run(db, workload, level, move |worker, _| {
				let own = own.clone();
				async move {
					let mut session = own.1[worker].lock().await;
					let (now, new) = if session.1 {
						(PASSWORD, OTHER)
					} else {
						(OTHER, PASSWORD)
					};
					let token = if change {
						own.0.sign_in.change_password(&session.0, now, new).await
					} else {
						own.0.sign_in.confirm_password(&session.0, now).await
					};
					let Ok(token) = token else { return false };
					session.0 = token.expose().to_owned();
					session.1 ^= change;
					true
				}
			})
			.await;
		}
	}
}

/// Many sign-ins at the same moment, and what they do to others meanwhile.
async fn overload(database: &str, world: &Arc<World>, burst: usize) {
	let workload = "overload: sign-ins at once";
	if !wanted(workload) {
		return;
	}
	let live = measure::reset_peak();
	let cpu = measure::cpu_time();
	let begin = Instant::now();
	let tasks: Vec<_> = (0..burst)
		.map(|n| {
			let world = world.clone();
			tokio::spawn(async move {
				let name = name(n % USERS);
				let result = world.sign_in.authenticate(&name, PASSWORD, true).await;
				(begin.elapsed(), result)
			})
		})
		.collect();
	let watch = |world: Arc<World>| async move {
		let (mut checks, mut ticks) = (Vec::new(), Vec::new());
		loop {
			let before = Instant::now();
			tokio::time::sleep(Duration::from_millis(1)).await;
			ticks.push(before.elapsed().saturating_sub(Duration::from_millis(1)));
			let before = Instant::now();
			let found = world.sign_in.authenticate_session(&world.tokens[0]).await;
			assert!(found.expect("a check during the overload").is_some());
			checks.push(before.elapsed());
			let mut sorted = CHECKS.lock().expect("not poisoned");
			sorted.0.clone_from(&checks);
			sorted.1.clone_from(&ticks);
		}
	};
	let watcher = tokio::spawn(watch(world.clone()));
	let (mut answered, mut busy, mut other) = (Vec::new(), Vec::new(), 0);
	for task in tasks {
		match task.await.expect("a sign-in panicked") {
			(time, Ok(attempt)) if attempt.result == SignInResult::Success => answered.push(time),
			(time, Err(IdentityError::Busy)) => busy.push(time),
			_ => other += 1,
		}
	}
	let elapsed = begin.elapsed();
	let cpu = measure::cpu_time() - cpu;
	watcher.abort();
	let (mut checks, mut ticks) = std::mem::take(&mut *CHECKS.lock().expect("not poisoned"));
	for times in [&mut answered, &mut busy, &mut checks, &mut ticks] {
		times.sort_unstable();
	}
	let ms = |times: &[Duration], percent| measure::percentile(times, percent) / 1000.0;
	eprintln!(
		"overload\t{database}\tburst {burst}\tanswered {} (p50 {:.0} ms, last {:.0} ms)\tbusy {} (last {:.1} ms)\tother {other}\tpeak heap {:.0} MiB\tcores used {:.1}\tsession checks p50 {:.1} p99 {:.1} ms\ttimer late p99 {:.1} ms",
		answered.len(),
		ms(&answered, 50.0),
		ms(&answered, 100.0),
		busy.len(),
		ms(&busy, 100.0),
		(measure::peak() - live) as f64 / 1048576.0,
		cpu.as_secs_f64() / elapsed.as_secs_f64(),
		ms(&checks, 50.0),
		ms(&checks, 99.0),
		ms(&ticks, 99.0),
	);
}

/// Session checks and timer delays seen during the current overload.
static CHECKS: std::sync::Mutex<(Vec<Duration>, Vec<Duration>)> =
	std::sync::Mutex::new((Vec::new(), Vec::new()));
