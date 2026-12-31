//! Question 2: does a session survive `revoke_sessions`?
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use axum_identity::core::abstractions::security_token_store::SecurityTokenStore;
use axum_identity::core::security_token::TokenPurpose;
use axum_identity::{SecondFactor, SecretToken, UserAccount};
use sqlx::Pool;

use crate::backend::Db;
use crate::common::{OTHER_PASSWORD, PASSWORD, db, migrated};
use crate::kit::*;

type Call = Pin<Box<dyn Future<Output = Result<Option<SecretToken>, String>> + Send>>;

const KINDS: [&str; 12] = [
	"confirm_password",
	"change_password",
	"change_email",
	"email_confirm_same_session",
	"email_confirm_two_sessions",
	"2fa_turn_on",
	"2fa_change_device",
	"2fa_turn_off",
	"2fa_confirm_identity",
	"2fa_finish_sign_in",
	"password_sign_in",
	"2fa_whole_sign_in",
];

fn levels() -> Vec<(&'static str, &'static str)> {
	match name() {
		"PostgreSQL" => vec![
			("default (read committed)", ""),
			("repeatable read", "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
		],
		"MySQL" => vec![
			("default (repeatable read)", ""),
			("read committed", "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED"),
		],
		_ => vec![("wal", "")],
	}
}

/// Prepares a user, and returns the request that will race.
async fn prepare(kind: &str, sign_in: &SignIn, two_factor: &TwoFactor, pool: &Pool<Db>, name: &str) -> (UserAccount<String>, Call) {
	let (a, t) = (sign_in.clone(), two_factor.clone());
	fn text<E: std::fmt::Debug>(e: E) -> String {
		format!("{e:?}")
	}
	if let Some(kind) = kind.strip_prefix("2fa_").filter(|k| *k != "turn_on") {
		let (user, secret, codes, s) = with_two_factor(sign_in, two_factor, name).await;
		forget_step(pool, &user).await;
		// An idle session next to it.
		sign_in_2fa(sign_in, two_factor, name, SecondFactor::RecoveryCode(codes[0].expose())).await.unwrap();
		let code = codes[1].expose().to_owned();
		let call: Call = match kind {
			"change_device" => {
				let e = two_factor.begin_enrollment(s.expose(), PASSWORD, Some(SecondFactor::RecoveryCode(codes[2].expose()))).await.unwrap();
				let new = totp(e.secret.expose());
				Box::pin(async move { t.confirm_enrollment(s.expose(), &new).await.map(|r| Some(r.session)).map_err(text) })
			}
			"turn_off" => Box::pin(async move { t.disable(s.expose(), SecondFactor::RecoveryCode(&code)).await.map(Some).map_err(text) }),
			"confirm_identity" => Box::pin(async move { t.confirm_identity(s.expose(), PASSWORD, SecondFactor::RecoveryCode(&code)).await.map(Some).map_err(text) }),
			"finish_sign_in" => {
				let c = two_factor.start_challenge(&user).await.unwrap();
				Box::pin(async move {
					let r = t.complete_sign_in(c.expose(), SecondFactor::RecoveryCode(&code), false).await.map_err(text)?;
					r.session.map(Some).ok_or(text(r.failure))
				})
			}
			"whole_sign_in" => {
				let _ = secret;
				let u = user.clone();
				Box::pin(async move {
					let c = t.start_challenge(&u).await.map_err(text)?;
					let r = t.complete_sign_in(c.expose(), SecondFactor::RecoveryCode(&code), false).await.map_err(text)?;
					r.session.map(Some).ok_or(text(r.failure))
				})
			}
			_ => unreachable!(),
		};
		return (user, call);
	}
	let user = register(sign_in, name).await;
	let s = session(sign_in, &user).await;
	let other = session(sign_in, &user).await;
	for _ in 0..2 {
		session(sign_in, &user).await;
	}
	let email = format!("new-{name}@example.com");
	let call: Call = match kind {
		"confirm_password" => Box::pin(async move { a.confirm_password(s.expose(), PASSWORD).await.map(Some).map_err(text) }),
		"change_password" => Box::pin(async move { a.change_password(s.expose(), PASSWORD, OTHER_PASSWORD).await.map(Some).map_err(text) }),
		"change_email" => Box::pin(async move { a.change_email(s.expose(), PASSWORD, &email).await.map(Some).map_err(text) }),
		"email_confirm_same_session" | "email_confirm_two_sessions" => {
			let token = sign_in.generate_email_change_token(s.expose(), PASSWORD, &email).await.unwrap();
			let used = if kind.ends_with("same_session") { s } else { other };
			Box::pin(async move { a.confirm_email_change(used.expose(), &email, token.expose()).await.map(Some).map_err(text) })
		}
		"2fa_turn_on" => {
			let e = two_factor.begin_enrollment(s.expose(), PASSWORD, None).await.unwrap();
			let code = totp(e.secret.expose());
			Box::pin(async move { t.confirm_enrollment(s.expose(), &code).await.map(|r| Some(r.session)).map_err(text) })
		}
		"password_sign_in" => {
			let u = user.clone();
			Box::pin(async move {
				let start = axum_identity::SessionStart::new([axum_identity::AuthMethod::Password]);
				a.create_session_with(&u, start).await.map(Some).map_err(text)
			})
		}
		_ => unreachable!("{kind}"),
	};
	(user, call)
}

/// The control: a sign-out that reads the tokens and then deletes them one by one.
async fn naive_revoke(sign_in: &SignIn, pool: &Pool<Db>, user: &UserAccount<String>) {
	let store = sign_in.identity_manager().manager().store();
	for purpose in ["two-factor", "session"] {
		let sql = format!("SELECT token_hash FROM security_tokens WHERE user_id = '{}' AND purpose = '{purpose}'", user.id);
		let hashes: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(sql)).fetch_all(pool).await.unwrap();
		let purpose = if purpose == "session" { TokenPurpose::Session } else { TokenPurpose::TwoFactor };
		for (hash,) in hashes {
			let _ = store.revoke_token(&hash, purpose).await;
		}
	}
}

#[derive(Default)]
struct Tally {
	rounds: usize,
	overlaps: usize,
	won: usize,
	refused: usize,
	errors: usize,
	survivors: usize,
	revoke_errors: usize,
	first_error: Option<String>,
}

async fn race(kind: &str, pool: &Pool<Db>, prefix: &str, rounds: usize, naive: bool, drops: bool) -> Tally {
	let (sign_in, two_factor) = managers(pool);
	let mut tally = Tally::default();
	let mut usual = Duration::from_millis(3);
	for round in 0..rounds {
		let (user, call) = prepare(kind, &sign_in, &two_factor, pool, &format!("{prefix}{round}")).await;
		// Spread over the time that the request takes, and a little before it.
		let step = usual.as_secs_f64() * 1.3 * ((round * 37 % 100) as f64 / 100.0) - usual.as_secs_f64() * 0.15;
		let (wait_revoke, wait_call) = if step >= 0.0 { (step, 0.0) } else { (0.0, -step) };
		let limit = if drops { usual.mul_f64((round * 53 % 100) as f64 / 90.0) } else { Duration::from_secs(60) };
		let competitor = tokio::spawn(async move {
			spin(wait_call).await;
			let begun = Instant::now();
			let result = tokio::time::timeout(limit, call).await;
			(begun, Instant::now(), result)
		});
		spin(wait_revoke).await;
		let begun = Instant::now();
		if naive {
			naive_revoke(&sign_in, pool, &user).await;
		} else if let Err(e) = sign_in.revoke_sessions(&user.id).await {
			tally.revoke_errors += 1;
			tally.first_error.get_or_insert(format!("revoke: {e:?}"));
		}
		let ended = Instant::now();
		let (call_begun, call_ended, result) = competitor.await.unwrap();
		if drops {
			// The server may still be busy with what was given up.
			tokio::time::sleep(Duration::from_millis(15)).await;
		} else {
			usual = usual.mul_f64(0.8) + (call_ended - call_begun).min(Duration::from_millis(200)).mul_f64(0.2);
		}
		tally.rounds += 1;
		tally.overlaps += usize::from(call_begun < ended && call_ended > begun);
		let mut alive = false;
		match result {
			Ok(Ok(token)) => {
				tally.won += 1;
				if let Some(token) = token {
					alive = sign_in.find_session_user(token.expose()).await.unwrap().is_some();
				}
			}
			Ok(Err(e)) if e.contains("Store(") => {
				tally.errors += 1;
				tally.first_error.get_or_insert(e.chars().take(160).collect());
			}
			_ => tally.refused += 1,
		}
		let listed = sign_in.list_sessions(&user.id).await.unwrap().len();
		tally.survivors += usize::from(alive || listed > 0);
	}
	tally
}

async fn spin(seconds: f64) {
	let end = Instant::now() + Duration::from_secs_f64(seconds);
	while Instant::now() < end {
		tokio::task::yield_now().await;
	}
}

fn rounds() -> usize {
	std::env::var("RT_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(200)
}

async fn all(label: &str, naive: bool, drops: bool) {
	let db = db!(migrated());
	for (at, (level, sql)) in levels().into_iter().enumerate() {
		let pool = wide_pool(&db, 16, sql).await;
		let mut tasks = tokio::task::JoinSet::new();
		let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(if name() == "SQLite" { 1 } else { 3 }));
		for (k, kind) in KINDS.into_iter().enumerate() {
			let (pool, permits) = (pool.clone(), permits.clone());
			tasks.spawn(async move {
				let _permit = permits.acquire_owned().await.unwrap();
				(kind, race(kind, &pool, &format!("{}{at}k{k}r", if drops { "d" } else { "u" }), rounds(), naive, drops).await)
			});
		}
		while let Some(done) = tasks.join_next().await {
			let (kind, t) = done.unwrap();
			println!(
				"RESULT [{}, {level}] {label} {kind}: rounds={} overlaps={} request_ok={} refused_or_dropped={} request_db_errors={} revoke_errors={} SURVIVORS={} {}",
				name(), t.rounds, t.overlaps, t.won, t.refused, t.errors, t.revoke_errors, t.survivors, t.first_error.unwrap_or_default()
			);
		}
		pool.close().await;
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b1_races() {
	all("B1", false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b2_control_naive_revoke() {
	all("B2 CONTROL naive", true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b3_races_with_dropped_requests() {
	all("B3 dropped", false, true).await;
}

/// B4. Not by luck: another connection holds a row, so that the request stops in the middle of its
/// transaction, and the revocation comes then. SQLite has one writer and no row locks.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b4_held_locks() {
	if name() == "SQLite" {
		println!("RESULT [SQLite] B4: not applicable, no row locks");
		return;
	}
	let db = db!(migrated());
	for (at, (level, sql)) in levels().into_iter().enumerate() {
		let pool = wide_pool(&db, 16, sql).await;
		let (sign_in, two_factor) = managers(&pool);
		for (k, kind) in KINDS.into_iter().enumerate() {
			let (mut survivors, mut cases, mut ok, mut naive_survivors) = (0, 0, 0, 0);
			let mut notes = Vec::new();
			for naive in [false, true] {
				// Which row is held: the user, or the n-th session of the user.
				for row in 0..5_usize {
					for first in ["request", "revoke"] {
						let user_name = format!("h{at}k{k}r{row}{first}{naive}");
						let (user, call) = prepare(kind, &sign_in, &two_factor, &pool, &user_name).await;
						let mut blocker = db.pool.begin().await.unwrap();
						let lock = if row == 0 {
							format!("SELECT id FROM user_accounts WHERE id = '{}' FOR UPDATE", user.id)
						} else {
							let list = format!("SELECT token_hash FROM security_tokens WHERE user_id = '{}' AND purpose <> 'email-change' ORDER BY token_hash", user.id);
							let rows: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(list)).fetch_all(&pool).await.unwrap();
							let Some((hash,)) = rows.get(row - 1) else { continue };
							format!("SELECT token_hash FROM security_tokens WHERE token_hash = '{hash}' FOR UPDATE")
						};
						sqlx::raw_sql(sqlx::AssertSqlSafe(lock)).execute(&mut *blocker).await.unwrap();
						let wait = Duration::from_millis(60);
						let (a, p, u) = (sign_in.clone(), pool.clone(), user.clone());
						let revoke = async move {
							if naive {
								naive_revoke(&a, &p, &u).await;
								Ok(0)
							} else {
								a.revoke_sessions(&u.id).await
							}
						};
						let (request, revoke) = if first == "request" {
							let c = tokio::spawn(call);
							tokio::time::sleep(wait).await;
							(c, tokio::spawn(revoke))
						} else {
							let r = tokio::spawn(revoke);
							tokio::time::sleep(wait).await;
							(tokio::spawn(call), r)
						};
						tokio::time::sleep(wait).await;
						blocker.rollback().await.unwrap();
						let revoked = revoke.await.unwrap();
						let request = request.await.unwrap();
						let left = sign_in.list_sessions(&user.id).await.unwrap().len();
						if naive {
							naive_survivors += usize::from(left > 0);
							continue;
						}
						cases += 1;
						ok += usize::from(request.is_ok());
						if left > 0 {
							survivors += 1;
							notes.push(format!("row {row}, {first} first"));
						}
						if let Err(e) = revoked {
							notes.push(format!("revoke failed: {e:?}"));
						}
					}
				}
			}
			println!("RESULT [{}, {level}] B4 {kind}: cases={cases} request_ok={ok} SURVIVORS={survivors} {notes:?} | CONTROL naive survivors={naive_survivors}", name());
		}
		pool.close().await;
	}
}

/// B5. The scan of the `DELETE` waits at one session, while a later one moves in front of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b5_session_moves_behind_the_scan() {
	if name() == "SQLite" {
		println!("RESULT [SQLite] B5: not applicable, no row locks");
		return;
	}
	let db = db!(migrated());
	for (at, (level, sql)) in levels().into_iter().enumerate() {
		let pool = wide_pool(&db, 16, sql).await;
		let (sign_in, _) = managers(&pool);
		let (mut survivors, mut works, mut renewed, mut errors) = (0, 0, 0, Vec::new());
		let rounds = 20;
		for round in 0..rounds {
			let user = register(&sign_in, &format!("m{at}r{round}")).await;
			let mut sessions = Vec::new();
			for _ in 0..12 {
				sessions.push(session(&sign_in, &user).await);
			}
			let list = format!("SELECT session_id, token_hash FROM security_tokens WHERE user_id = '{}' ORDER BY token_hash", user.id);
			let rows: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(list)).fetch_all(&pool).await.unwrap();
			// The last one renews, and somebody uses the one before it.
			let (last, held) = (&rows[11].0, &rows[10].1);
			let mut mover = None;
			for s in &sessions {
				let p = axum_identity::SessionAuthenticator::authenticate_session(&sign_in, s.expose()).await.unwrap().unwrap();
				if p.session().unwrap().id() == Some(last.as_str()) {
					mover = Some(s.clone());
				}
			}
			let mover = mover.unwrap();
			let mut blocker = db.pool.begin().await.unwrap();
			let lock = format!("SELECT token_hash FROM security_tokens WHERE token_hash = '{held}' FOR UPDATE");
			sqlx::raw_sql(sqlx::AssertSqlSafe(lock)).execute(&mut *blocker).await.unwrap();
			let (a, id) = (sign_in.clone(), user.id.clone());
			let revoke = tokio::spawn(async move { a.revoke_sessions(&id).await });
			tokio::time::sleep(Duration::from_millis(60)).await;
			let a = sign_in.clone();
			let renew = tokio::spawn(async move { a.confirm_password(mover.expose(), PASSWORD).await });
			tokio::time::sleep(Duration::from_millis(60)).await;
			blocker.rollback().await.unwrap();
			if let Err(e) = revoke.await.unwrap() {
				errors.push(format!("{e:?}"));
			}
			let renew = renew.await.unwrap();
			renewed += usize::from(renew.is_ok());
			if let Ok(token) = &renew {
				works += usize::from(sign_in.find_session_user(token.expose()).await.unwrap().is_some());
			}
			survivors += usize::from(!sign_in.list_sessions(&user.id).await.unwrap().is_empty());
		}
		println!("RESULT [{}, {level}] B5 scan: rounds={rounds} renewed={renewed} SURVIVORS={survivors} new_token_works_after_revoke={works} revoke_errors={}", name(), errors.len());
		pool.close().await;
	}
}

/// B6. The one suspicious case: `confirm_email_in_session` in a *second* session, raced with
/// `revoke_sessions`, around a deadlock. Checks directly whether ANY token of the user still
/// authenticates after `revoke_sessions` returned Ok. Deterministic: a blocker holds a row so the
/// two collide, both orderings, every row.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn q2_b6_email_confirm_two_sessions_survivor() {
	let db = db!(migrated());
	let chosen: Vec<_> = match std::env::var("RT_LEVEL").ok().and_then(|n| n.parse::<usize>().ok()) {
		Some(i) => levels().into_iter().skip(i).take(1).collect(),
		None => levels(),
	};
	for (level, sql) in chosen {
		let pool = wide_pool(&db, 10, sql).await;
		let (sign_in, _) = managers(&pool);
		let (mut survivors, mut revoke_err, mut req_ok, mut cases, mut deadlocks) = (0, 0, 0, 0, 0);
		let mut notes: Vec<String> = Vec::new();
		let lucky = name() == "SQLite";
		let rows: Vec<i64> = if lucky { (0..1).collect() } else { (0..6).collect() };
		for round in 0..if lucky { 400 } else { std::env::var("RT_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(24) } {
			for &row in &rows {
				for first in ["request", "revoke"] {
					let user = register(&sign_in, &format!("e{round}r{row}{first}")).await;
					// Two live sessions and two spares. `other` confirms the token that `s` asked for.
					let s = session(&sign_in, &user).await;
					let other = session(&sign_in, &user).await;
					session(&sign_in, &user).await;
					let email = format!("moved-{}@example.com", user.id);
					let token = sign_in.generate_email_change_token(s.expose(), PASSWORD, &email).await.unwrap();
					let all_before: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
						"SELECT token_hash FROM security_tokens WHERE user_id = '{}' AND purpose = 'session'", user.id
					))).fetch_all(&pool).await.unwrap();

					let blocker_lock = if lucky {
						None
					} else if row == 0 {
						Some(format!("SELECT id FROM user_accounts WHERE id = '{}' FOR UPDATE", user.id))
					} else {
						all_before.get(row as usize - 1).map(|(h,)| format!("SELECT token_hash FROM security_tokens WHERE token_hash = '{h}' FOR UPDATE"))
					};
					let mut blocker = match &blocker_lock {
						Some(lock) => {
							let mut b = db.pool.begin().await.unwrap();
							sqlx::raw_sql(sqlx::AssertSqlSafe(lock.clone())).execute(&mut *b).await.unwrap();
							Some(b)
						}
						None => None,
					};
					let (a1, a2) = (sign_in.clone(), sign_in.clone());
					let (o, e, id) = (other.clone(), email.clone(), user.id.clone());
					let tok = token.expose().to_owned();
					let confirm = move || tokio::spawn(async move { a1.confirm_email_change(o.expose(), &e, &tok).await.map_err(|x| format!("{x:?}")) });
					let revoke = move || tokio::spawn(async move { a2.revoke_sessions(&id).await });
					let wait = std::time::Duration::from_millis(50);
					let (req, rev) = if first == "request" {
						let c = confirm();
						tokio::time::sleep(wait).await;
						(c, revoke())
					} else {
						let r = revoke();
						tokio::time::sleep(wait).await;
						(confirm(), r)
					};
					tokio::time::sleep(wait).await;
					if let Some(b) = blocker.take() { b.rollback().await.unwrap(); }
					let req = req.await.unwrap();
					let rev = rev.await.unwrap();
					cases += 1;
					if let Err(e) = &rev { revoke_err += 1; notes.push(format!("revoke {e:?}")); }
					let confirmed_token = req.as_ref().ok().map(|t| t.expose().to_owned());
					match &req {
						Ok(_) => req_ok += 1,
						Err(e) if e.contains("1213") || e.contains("40001") || e.contains("40P01") => deadlocks += 1,
						Err(_) => {}
					}
					// The real test: after revoke returned, does ANY token still authenticate?
					if rev.is_ok() {
						let mut usable = false;
						for t in [confirmed_token.as_deref(), Some(s.expose()), Some(other.expose())].into_iter().flatten() {
							usable |= sign_in.find_session_user(t).await.unwrap().is_some();
						}
						let listed = sign_in.list_sessions(&user.id).await.unwrap();
						let email_now = reload(&sign_in, &user).await.email.clone().unwrap_or_default();
						let moved = email_now == email;
						// A second revoke: does it find and kill the survivor?
						let second = sign_in.revoke_sessions(&user.id).await.unwrap();
						let after = sign_in.list_sessions(&user.id).await.unwrap().len();
						let still = match confirmed_token.as_deref() { Some(t) => sign_in.find_session_user(t).await.unwrap().is_some(), None => false };
						if !listed.is_empty() || usable {
							survivors += 1;
							notes.push(format!("SURVIVOR round={round} row={row} {first}-first confirm_ok={} listed={} usable={usable} email_moved={moved} second_revoke_deleted={second} left_after_second={after} token_usable_after_second={still}", confirmed_token.is_some(), listed.len()));
						}
					}
				}
			}
		}
		notes.truncate(8);
		println!("RESULT [{}, {level}] B6 email-confirm two-session vs revoke: cases={cases} request_ok={req_ok} deadlocks={deadlocks} revoke_errors={revoke_err} SURVIVORS={survivors} {notes:?}", name());
		pool.close().await;
	}
}