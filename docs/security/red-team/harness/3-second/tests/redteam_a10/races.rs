//! Races against `revoke_sessions`, and of a sign-in against a new password.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::*;
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::pool::PoolOptions;
use sqlx::{AssertSqlSafe, Database, Pool};

use crate::backend::Db;
use crate::common::*;

pub(crate) type TwoFactor = TwoFactorManager<String, Users, SecretKeys, FastHasher>;

pub(crate) fn two_factor(s: &SignIn) -> TwoFactor {
	TwoFactorManager::new(s.clone(), SecretKeys::new("a", &std::array::from_fn(|i| i as u8)).unwrap(), "RT")
}
pub(crate) fn now() -> i64 {
	SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}
pub(crate) fn code(secret: &str) -> String {
	let (mut out, mut bits, mut n) = (vec![], 0u32, 0);
	for c in secret.bytes() {
		let v = if c.is_ascii_uppercase() { c - b'A' } else { c - b'2' + 26 };
		bits = (bits << 5) | u32::from(v);
		n += 5;
		if n >= 8 {
			n -= 8;
			out.push((bits >> n) as u8);
			bits &= (1 << n) - 1;
		}
	}
	code_at(&out, step_at(now()))
}
pub(crate) fn hash(purpose: &str, token: &str) -> String {
	let mut h = Sha256::new();
	h.update(purpose);
	h.update([0]);
	h.update(token);
	h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) async fn sql(pool: &Pool<Db>, q: String) -> u64 {
	sqlx::raw_sql(AssertSqlSafe(q)).execute(pool).await.unwrap().rows_affected()
}
pub(crate) fn why<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
	r.map_err(|e| {
		let s = format!("{e:?}");
		if s.contains("1213") || s.contains("40P01") { return "Store(deadlock)".into(); }
		if s.contains("40001") { return "Store(serialization)".into(); }
		if s.starts_with("Store") { return s.chars().take(90).collect(); }
		s.chars().take_while(|c| c.is_alphanumeric()).collect()
	})
}
pub(crate) fn isolations() -> &'static [&'static str] {
	if Db::NAME == "SQLite" { &["SERIALIZABLE"] } else { &["READ COMMITTED", "REPEATABLE READ"] }
}
pub(crate) async fn pool_for(db: &TestDb, iso: &'static str, connections: u32) -> Pool<Db> {
	let pool = PoolOptions::<Db>::new()
		.max_connections(connections)
		.acquire_timeout(Duration::from_secs(60))
		.after_connect(move |c, _| {
			Box::pin(async move {
				let q = match Db::NAME {
					"PostgreSQL" => format!("SET default_transaction_isolation = '{}'", iso.to_lowercase()),
					"MySQL" => format!("SET SESSION TRANSACTION ISOLATION LEVEL {iso}"),
					_ => "SELECT 1".into(),
				};
				sqlx::raw_sql(AssertSqlSafe(q)).execute(c).await.map(drop)
			})
		})
		.connect_with(db.pool.connect_options().as_ref().clone())
		.await
		.unwrap();
	if Db::NAME != "SQLite" {
		let q = if Db::NAME == "MySQL" { "SELECT @@transaction_isolation" } else { "SHOW transaction_isolation" };
		let set: String = sqlx::query_scalar(q).fetch_one(&pool).await.unwrap();
		assert_eq!(set.to_uppercase().replace('-', " "), iso);
	}
	pool
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode { Plain, Meet, Decoy, Drop }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
	EmailSame, EmailSecond, NewPassword, TurnOn, TurnOff, ChangeDevice, SignIn, SignIn2f,
	ConfirmPassword, ThiefNoise, ThiefNoiseOwnerConfirms,
}

#[derive(Default, Clone)]
struct Case {
	user: Option<UserAccount<String>>,
	/// Every session token that exists before the race.
	old: Vec<String>,
	acting: String,
	second: String,
	email: String,
	email_token: String,
	code: String,
	recovery: String,
	challenge: String,
	decoy: String,
}
pub(crate) fn unique() -> String { uuid::Uuid::new_v4().simple().to_string() }

pub(crate) async fn register(s: &SignIn) -> UserAccount<String> {
	let name = format!("u{}", unique());
	let mut u = UserAccount::<String>::create(&name);
	u.email = Some(format!("{name}@example.com"));
	s.identity_manager().create(&mut u, PASSWORD).await.unwrap();
	u
}
pub(crate) async fn session(s: &SignIn, u: &UserAccount<String>) -> String {
	s.create_session_with(u, SessionStart::new([AuthMethod::Password])).await.unwrap().expose().to_owned()
}
pub(crate) async fn reload(s: &SignIn, u: &UserAccount<String>) -> UserAccount<String> {
	s.identity_manager().find_by_id(&u.id).await.unwrap().unwrap()
}
/// Turns two-factor on. Returns the user, the secret, the recovery codes and the session.
pub(crate) async fn enrolled(s: &SignIn) -> (UserAccount<String>, String, Vec<String>, String) {
	let u = register(s).await;
	let t = session(s, &u).await;
	let tf = two_factor(s);
	let e = tf.begin_enrollment(&t, PASSWORD, None).await.unwrap();
	let secret = e.secret.expose().to_owned();
	let on = tf.confirm_enrollment(&t, &code(&secret)).await.unwrap();
	let codes = on.recovery_codes.iter().map(|c| c.expose().to_owned()).collect();
	(reload(s, &u).await, secret, codes, on.session.expose().to_owned())
}
pub(crate) async fn challenge(s: &SignIn, u: &UserAccount<String>) -> String {
	let a = s.authenticate(u.user_name.as_deref().unwrap(), PASSWORD, true).await.unwrap();
	let u = a.needs_second_factor.expect("two-factor is on");
	two_factor(s).start_challenge(&u).await.unwrap().expose().to_owned()
}
pub(crate) async fn full_sign_in(s: &SignIn, u: &UserAccount<String>, recovery: &str) -> Option<String> {
	let c = challenge(s, u).await;
	let a = two_factor(s).complete_sign_in(&c, SecondFactor::RecoveryCode(recovery), false).await.unwrap();
	a.session.map(|t| t.expose().to_owned())
}

async fn prepare(s: &SignIn, act: Act) -> Case {
	let mut c = Case::default();
	match act {
		Act::TurnOff | Act::ChangeDevice | Act::SignIn2f => {
			let (u, _, codes, t) = enrolled(s).await;
			c.acting = t;
			c.second = full_sign_in(s, &u, &codes[0]).await.unwrap();
			c.recovery = codes[1].clone();
			if act == Act::ChangeDevice {
				let e = two_factor(s)
					.begin_enrollment(&c.acting, PASSWORD, Some(SecondFactor::RecoveryCode(&codes[2])))
					.await
					.unwrap();
				c.code = code(e.secret.expose());
			}
			if act == Act::SignIn2f { c.challenge = challenge(s, &u).await; }
			c.user = Some(u);
		}
		_ => {
			let u = register(s).await;
			c.acting = session(s, &u).await;
			c.second = session(s, &u).await;
			c.email = format!("n{}@example.com", unique());
			if matches!(act, Act::EmailSame | Act::EmailSecond) {
				let t = s.generate_email_change_token(&c.acting, PASSWORD, &c.email).await.unwrap();
				c.email_token = t.expose().to_owned();
			}
			if act == Act::TurnOn {
				let e = two_factor(s).begin_enrollment(&c.acting, PASSWORD, None).await.unwrap();
				c.code = code(e.secret.expose());
			}
			c.user = Some(u);
		}
	}
	// One more session in the middle of the order of the hashes.
	c.decoy = format!("7f{}{}", unique(), &unique()[..30]);
	let u = c.user.as_ref().unwrap();
	let n = sql(s.identity_manager().manager().store().pool(), format!(
		"INSERT INTO security_tokens (token_hash, user_id, purpose, security_stamp, created_at, expires_at, session_id) \
		 SELECT '{}', id, 'session', security_stamp, {}, {}, 'decoy{}' FROM user_accounts WHERE id = '{}'",
		c.decoy, now(), now() + 3600, &unique()[..20], u.id)).await;
	assert_eq!(n, 1);
	c.old = vec![c.acting.clone(), c.second.clone()];
	c
}

/// The new token, or why there is none.
async fn perform(s: &SignIn, act: Act, c: &Case) -> Result<Option<String>, String> {
	let tf = two_factor(s);
	let some = |t: SecretToken| Some(t.expose().to_owned());
	let u = c.user.as_ref().unwrap();
	match act {
		Act::EmailSame => why(s.confirm_email_change(&c.acting, &c.email, &c.email_token).await).map(some),
		Act::EmailSecond => why(s.confirm_email_change(&c.second, &c.email, &c.email_token).await).map(some),
		Act::NewPassword => why(s.change_password(&c.acting, PASSWORD, OTHER_PASSWORD).await).map(some),
		Act::TurnOn | Act::ChangeDevice => why(tf.confirm_enrollment(&c.acting, &c.code).await).map(|e| some(e.session)),
		Act::TurnOff => why(tf.disable(&c.acting, SecondFactor::RecoveryCode(&c.recovery)).await).map(some),
		Act::ConfirmPassword => why(s.confirm_password(&c.acting, PASSWORD).await).map(some),
		Act::SignIn => {
			let a = why(s.authenticate(u.user_name.as_deref().unwrap(), PASSWORD, true).await)?;
			let user = a.user.ok_or("Refused")?;
			why(s.create_session_with(&user, SessionStart::new([AuthMethod::Password])).await).map(some)
		}
		Act::SignIn2f => {
			let a = why(tf.complete_sign_in(&c.challenge, SecondFactor::RecoveryCode(&c.recovery), false).await)?;
			a.session.map(some).ok_or("Refused".into())
		}
		// Everything that a session alone lets one write, in parallel.
		Act::ThiefNoise | Act::ThiefNoiseOwnerConfirms => {
			let idle = async |token: &str| {
				for _ in 0..4 { let _ = s.find_session_user(token).await; }
			};
			let owner = async {
				if act == Act::ThiefNoiseOwnerConfirms { let _ = s.confirm_password(&c.second, PASSWORD).await; }
			};
			tokio::join!(
				async { let _ = s.confirm_password(&c.acting, "wrong").await; },
				async { let _ = s.confirm_password(&c.acting, "wrong 2").await; },
				async { let _ = tf.confirm_enrollment(&c.acting, "000000").await; },
				async { let _ = tf.begin_enrollment(&c.acting, "wrong 3", None).await; },
				idle(&c.acting), idle(&c.acting), owner,
			);
			Ok(None)
		}
	}
}

/// What `revoke_sessions` would be if it deleted only what it had read before: the control.
async fn naive_revoke(pool: &Pool<Db>, id: &str) -> Result<u64, String> {
	let q = format!("SELECT token_hash FROM security_tokens WHERE user_id = '{id}'");
	let all: Vec<(String,)> = why(sqlx::query_as(AssertSqlSafe(q)).fetch_all(pool).await)?;
	for (h,) in &all {
		let q = format!("DELETE FROM security_tokens WHERE token_hash = '{h}'");
		why(sqlx::raw_sql(AssertSqlSafe(q)).execute(pool).await)?;
	}
	Ok(all.len() as u64)
}

async fn give_up<F: Future>(waits: usize, f: F) -> Option<F::Output> {
	let mut f = std::pin::pin!(f);
	let mut n = 0;
	std::future::poll_fn(|cx| {
		if n >= waits { return std::task::Poll::Ready(None); }
		if let std::task::Poll::Ready(r) = f.as_mut().poll(cx) { return std::task::Poll::Ready(Some(r)); }
		n += 1;
		std::task::Poll::Pending
	}).await
}

#[derive(Default, Debug)]
struct Tally {
	rounds: u32, overlap: u32, both_waited: u32, act_ok: u32, dropped: u32, revoke_ok: u32,
	survived: u32, old_token_works: u32, new_sign_in: u32, pending_survived: u32,
	refused: BTreeMap<String, u32>, revoke_err: BTreeMap<String, u32>,
}

/// Holds the lock of one session, or of the whole database on SQLite, until it is dropped.
async fn hold(pool: &Pool<Db>, token_hash: &str) -> sqlx::Transaction<'static, Db> {
	if Db::NAME == "SQLite" { return pool.begin_with("BEGIN IMMEDIATE").await.unwrap(); }
	let mut tx = pool.begin().await.unwrap();
	let q = format!("SELECT token_hash FROM security_tokens WHERE token_hash = '{token_hash}' FOR UPDATE");
	sqlx::raw_sql(AssertSqlSafe(q)).execute(&mut *tx).await.unwrap();
	tx
}

async fn round(s: SignIn, blockers: Pool<Db>, act: Act, mode: Mode, naive: bool, typical: Arc<AtomicU64>, i: u32) -> Tally {
	let mut t = Tally { rounds: 1, ..Default::default() };
	let c = Arc::new(prepare(&s, act).await);
	let id = c.user.as_ref().unwrap().id.clone();
	let pool = s.identity_manager().manager().store().pool().clone();
	if matches!(act, Act::ThiefNoise | Act::ThiefNoiseOwnerConfirms) {
		// So that each request of the thief moves the idle limit until it is far enough.
		sql(&pool, format!("UPDATE security_tokens SET idle_expires_at = {} WHERE user_id = '{id}'", now() + 60)).await;
	}
	let (wait_act, wait_revoke, waits) = {
		let mut r = rand::rng();
		let span = typical.load(Ordering::Relaxed).max(200);
		(r.random_range(0..=span / 4), r.random_range(0..=span), r.random_range(1..=24))
	};
	let precise = async |us: u64| {
		let end = Instant::now() + Duration::from_micros(us);
		while Instant::now() < end { tokio::task::yield_now().await; }
	};
	let (s1, c1) = (s.clone(), c.clone());
	let plain = matches!(mode, Mode::Plain | Mode::Drop);
	let first_act = i % 2 == 0;
	let acting = async move {
		if plain { precise(wait_act).await; }
		let from = Instant::now();
		let r = if mode == Mode::Drop { give_up(waits, perform(&s1, act, &c1)).await } else { Some(perform(&s1, act, &c1).await) };
		(r, from, Instant::now())
	};
	let (s2, id2, pool2) = (s.clone(), id.clone(), pool.clone());
	let revoking = async move {
		if plain { precise(wait_revoke).await; }
		let from = Instant::now();
		let r = if naive { naive_revoke(&pool2, &id2).await } else { why(s2.revoke_sessions(&id2).await) };
		(r, from, Instant::now())
	};
	let locked = match (mode, act) {
		(Mode::Decoy, _) | (_, Act::SignIn) => c.decoy.clone(),
		(_, Act::SignIn2f) => hash("two-factor", &c.challenge),
		(_, Act::EmailSecond) if i % 4 < 2 => hash("session", &c.second),
		_ => hash("session", &c.acting),
	};
	let ((a, a0, a1), (r, r0, r1)) = if plain {
		let (a, r) = (tokio::spawn(acting), tokio::spawn(revoking));
		(a.await.unwrap(), r.await.unwrap())
	} else {
		let blocker = hold(&blockers, &locked).await;
		let ms = Duration::from_millis;
		let (a, r);
		if mode == Mode::Decoy || !first_act {
			r = tokio::spawn(revoking);
			tokio::time::sleep(ms(12)).await;
			a = tokio::spawn(acting);
		} else {
			a = tokio::spawn(acting);
			tokio::time::sleep(ms(12)).await;
			r = tokio::spawn(revoking);
		}
		tokio::time::sleep(ms(20)).await;
		// With a decoy it is enough that the sweep has begun and cannot end before the other has.
		if !r.is_finished() && (mode == Mode::Decoy || !a.is_finished()) { t.both_waited = 1; }
		blocker.rollback().await.unwrap();
		(a.await.unwrap(), r.await.unwrap())
	};
	if a0 < r1 && r0 < a1 { t.overlap = 1; }
	if plain && matches!(a, Some(Ok(_))) {
		let took = (a1 - a0).as_micros() as u64;
		let old = typical.load(Ordering::Relaxed);
		typical.store(if old == 0 { took } else { (old * 7 + took) / 8 }, Ordering::Relaxed);
	}
	let mut new = None;
	match a {
		None => { t.dropped = 1; tokio::time::sleep(Duration::from_millis(8)).await; }
		Some(Ok(token)) => { t.act_ok = 1; new = token; }
		Some(Err(e)) => { *t.refused.entry(e).or_default() += 1; }
	}
	if let Err(e) = r { *t.revoke_err.entry(e).or_default() += 1; return t; }
	t.revoke_ok = 1;
	for old in &c.old {
		if s.authenticate_session(old).await.unwrap().is_some() { t.old_token_works += 1; }
	}
	let left = s.list_sessions(&id).await.unwrap().len() as u32;
	if matches!(act, Act::SignIn | Act::SignIn2f) {
		t.new_sign_in = u32::from(left > 0);
	} else if left > 0 {
		t.survived = 1;
	}
	if let Some(new) = &new && !matches!(act, Act::SignIn | Act::SignIn2f) {
		assert_eq!(s.authenticate_session(new).await.unwrap().is_some(), left > 0);
	}
	// What was begun in a session that has ended must not go on in the next one.
	let user = reload(&s, c.user.as_ref().unwrap()).await;
	if t.act_ok == 0 && !naive {
		if act == Act::TurnOn && !user.two_factor_enabled {
			let next = session(&s, &user).await;
			if two_factor(&s).confirm_enrollment(&next, &c.code).await.is_ok() { t.pending_survived = 1; }
		}
		if matches!(act, Act::EmailSame | Act::EmailSecond) && user.email.as_deref() != Some(&c.email) {
			let next = session(&s, &user).await;
			if s.confirm_email_change(&next, &c.email, &c.email_token).await.is_ok() { t.pending_survived = 1; }
		}
	}
	t
}

fn add(a: &mut Tally, b: Tally) {
	a.rounds += b.rounds; a.overlap += b.overlap; a.both_waited += b.both_waited; a.act_ok += b.act_ok;
	a.dropped += b.dropped; a.revoke_ok += b.revoke_ok; a.survived += b.survived;
	a.old_token_works += b.old_token_works; a.new_sign_in += b.new_sign_in; a.pending_survived += b.pending_survived;
	for (k, v) in b.refused { *a.refused.entry(k).or_default() += v; }
	for (k, v) in b.revoke_err { *a.revoke_err.entry(k).or_default() += v; }
}

pub(crate) fn rounds() -> u32 { std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(300) }

async fn race(s: &SignIn, blockers: &Pool<Db>, act: Act, mode: Mode, naive: bool, iso: &str, rounds: u32) -> Tally {
	let (typical, mut total) = (Arc::new(AtomicU64::new(0)), Tally::default());
	let mut set = tokio::task::JoinSet::new();
	let begun = Instant::now();
	for i in 0..rounds {
		if set.len() >= 4 { add(&mut total, set.join_next().await.unwrap().unwrap()); }
		set.spawn(round(s.clone(), blockers.clone(), act, mode, naive, typical.clone(), i));
	}
	while let Some(t) = set.join_next().await { add(&mut total, t.unwrap()); }
	let naive = if naive { "CONTROL " } else { "" };
	println!("RACE {naive}{} | {iso} | {act:?} | {mode:?} | {total:?} | {:.1?}", Db::NAME, begun.elapsed());
	total
}

fn options() -> IdentityOptions {
	let mut o = IdentityOptions::default();
	o.token.session_idle_secs = 600;
	o
}

async fn all(acts: &[Act], modes: &[Mode], naive: bool, rounds: u32) {
	let db = db!(migrated());
	for iso in isolations() {
		let pool = pool_for(&db, iso, 24).await;
		let blockers = pool_for(&db, iso, 6).await;
		let s = sign_in_with(&pool, options());
		for act in acts {
			for mode in modes { race(&s, &blockers, *act, *mode, naive, iso, rounds).await; }
		}
		pool.close().await;
		blockers.close().await;
	}
}
const MODES: &[Mode] = &[Mode::Plain, Mode::Meet, Mode::Decoy, Mode::Drop];

#[tokio::test(flavor = "multi_thread")]
async fn race_1_email() { all(&[Act::EmailSame, Act::EmailSecond], MODES, false, rounds()).await; }
#[tokio::test(flavor = "multi_thread")]
async fn race_2_password() { all(&[Act::NewPassword], MODES, false, rounds()).await; }
#[tokio::test(flavor = "multi_thread")]
async fn race_3_two_factor() { all(&[Act::TurnOn, Act::TurnOff, Act::ChangeDevice], MODES, false, rounds()).await; }
#[tokio::test(flavor = "multi_thread")]
async fn race_4_sign_in() { all(&[Act::SignIn, Act::SignIn2f], MODES, false, rounds()).await; }
#[tokio::test(flavor = "multi_thread")]
async fn race_5_thief_without_password() {
	all(&[Act::ThiefNoise, Act::ThiefNoiseOwnerConfirms, Act::ConfirmPassword], &[Mode::Plain, Mode::Meet, Mode::Decoy], false, rounds()).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn race_0_controls() {
	all(&[Act::EmailSame, Act::EmailSecond, Act::NewPassword, Act::TurnOn, Act::TurnOff, Act::ChangeDevice], &[Mode::Plain, Mode::Meet, Mode::Decoy], true, 100).await;
}

/// A new password against a sign-in with the old one, with and without two-factor.
#[tokio::test(flavor = "multi_thread")]
async fn race_6_old_password() {
	let db = db!(migrated());
	for iso in isolations() {
		let pool = pool_for(&db, iso, 24).await;
		let blockers = pool_for(&db, iso, 6).await;
		let s = sign_in_with(&pool, options());
		for (second, lock, naive) in [(false, false, false), (false, true, false), (true, false, false), (true, true, false), (false, false, true)] {
			let n = if naive { 100 } else { rounds() };
			let mut tally: BTreeMap<&str, u32> = BTreeMap::new();
			for i in 0..n {
				let (u, changer, ch, rec) = if second {
					let (u, _, codes, t) = enrolled(&s).await;
					let ch = challenge(&s, &u).await;
					(u, t, ch, codes[0].clone())
				} else {
					let u = register(&s).await;
					let t = session(&s, &u).await;
					(u, t, String::new(), String::new())
				};
				let blocker = if lock {
					if Db::NAME == "SQLite" { Some(blockers.begin_with("BEGIN IMMEDIATE").await.unwrap()) } else {
						let mut tx = blockers.begin().await.unwrap();
						sqlx::raw_sql(AssertSqlSafe(format!("SELECT id FROM user_accounts WHERE id = '{}' FOR UPDATE", u.id))).execute(&mut *tx).await.unwrap();
						Some(tx)
					}
				} else { None };
				let (s1, s2, u2, p2) = (s.clone(), s.clone(), u.clone(), pool.clone());
				let (w1, w2) = { let mut r = rand::rng(); (r.random_range(0..1500), r.random_range(0..4000)) };
				let spin = |us: u64| async move { let e = Instant::now() + Duration::from_micros(us); while Instant::now() < e { tokio::task::yield_now().await } };
				let change = async move {
					if !lock { spin(w1).await; }
					let f = Instant::now();
					(why(s1.change_password(&changer, PASSWORD, OTHER_PASSWORD).await), f, Instant::now())
				};
				let enter = async move {
					if !lock { spin(w2).await; }
					let f = Instant::now();
					let r = if second {
						two_factor(&s2).complete_sign_in(&ch, SecondFactor::RecoveryCode(&rec), false).await.map(|a| a.session.map(|t| t.expose().to_owned())).ok().flatten()
					} else {
						match s2.authenticate(u2.user_name.as_deref().unwrap(), PASSWORD, true).await {
							Ok(SignInAttempt { user: Some(user), .. }) if naive => {
								// The control: a session that takes whatever stamp the user has by now.
								tokio::time::sleep(Duration::from_millis(3)).await;
								let t = unique();
								sql(&p2, format!("INSERT INTO security_tokens (token_hash, user_id, purpose, security_stamp, created_at, expires_at, session_id) SELECT '{}', id, 'session', security_stamp, {}, {}, '{}' FROM user_accounts WHERE id = '{}'", hash("session", &t), now(), now() + 3600, unique(), user.id)).await;
								Some(t)
							}
							Ok(SignInAttempt { user: Some(user), .. }) => s2.create_session_with(&user, SessionStart::new([AuthMethod::Password])).await.ok().map(|t| t.expose().to_owned()),
							_ => None,
						}
					};
					(r, f, Instant::now())
				};
				let (a, b) = if i % 2 == 0 { let a = tokio::spawn(change); if lock { tokio::time::sleep(Duration::from_millis(8)).await; } (a, tokio::spawn(enter)) }
					else { let b = tokio::spawn(enter); if lock { tokio::time::sleep(Duration::from_millis(8)).await; } (tokio::spawn(change), b) };
				if let Some(blocker) = blocker {
					tokio::time::sleep(Duration::from_millis(15)).await;
					if !a.is_finished() && !b.is_finished() { *tally.entry("both_waited").or_default() += 1; }
					blocker.rollback().await.unwrap();
				}
				let ((changed, a0, a1), (entered, b0, b1)) = (a.await.unwrap(), b.await.unwrap());
				if a0 < b1 && b0 < a1 { *tally.entry("overlap").or_default() += 1; }
				if entered.is_some() { *tally.entry("old password got a token").or_default() += 1; }
				match changed {
					Ok(token) => {
						*tally.entry("changed").or_default() += 1;
						assert!(s.authenticate_session(token.expose()).await.unwrap().is_some());
						if let Some(t) = entered && s.authenticate_session(&t).await.unwrap().is_some() { *tally.entry("OLD PASSWORD LIVES").or_default() += 1; }
						if s.list_sessions(&u.id).await.unwrap().len() != 1 { *tally.entry("NOT ONE SESSION").or_default() += 1; }
					}
					Err(e) => { *tally.entry(if e.starts_with("Store") { "change: store error" } else { "change refused" }).or_default() += 1; }
				}
			}
			println!("OLDPW {}{} | {iso} | two-factor {second} | user locked {lock} | rounds {n} | {tally:?}", if naive { "CONTROL " } else { "" }, Db::NAME);
		}
		pool.close().await;
		blockers.close().await;
	}
}
