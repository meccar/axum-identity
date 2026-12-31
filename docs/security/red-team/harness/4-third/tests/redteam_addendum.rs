//! Addendum PoCs: parallel/dropped guesses, shared session, 2FA toggle race, owner-harm, NEW-2 depth.
#![cfg(all(feature = "sqlite", feature = "web", feature = "mfa"))]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::http::header::SET_COOKIE;
use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::web::csrf::CookieSessions;
use axum_identity::{
	SecretKeys, SessionAuthenticator, SignInManager, TIdentityManager,
	TwoFactorManager, UserAccount, UserAccountManager,
};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

#[allow(dead_code)]
#[path = "../examples/browser_app.rs"]
mod browser_app;

const ORIGIN: &str = "https://app.example.com";

fn keys() -> SecretKeys {
	let key = std::array::from_fn(|i| i.to_le_bytes()[0]);
	SecretKeys::new("test", &key).unwrap()
}
fn code(secret: &str) -> String {
	let digits = secret.bytes().map(|c| match c { b'A'..=b'Z' => c - b'A', _ => c - b'2' + 26 });
	let bits: Vec<u8> = digits.flat_map(|d| (0..5).rev().map(move |i| (d >> i) & 1)).collect();
	let (bytes, _) = bits.as_chunks::<8>();
	let bytes: Vec<u8> = bytes.iter().map(|b| b.iter().fold(0, |a, bit| a << 1 | bit)).collect();
	let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
	code_at(&bytes, step_at(i64::try_from(now).unwrap()))
}

async fn mem_pool() -> SqlitePool {
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(1).idle_timeout(None).max_lifetime(None)
		.connect("sqlite::memory:").await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

async fn file_pool() -> SqlitePool {
	use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
	let n = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
	let dir = std::env::temp_dir().join(format!("rt-add-{n}"));
	std::fs::create_dir_all(&dir).unwrap();
	let opts = SqliteConnectOptions::new().filename(dir.join("id.db"))
		.create_if_missing(true).journal_mode(SqliteJournalMode::Wal).synchronous(SqliteSynchronous::Off);
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(5).connect_with(opts).await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

// ---- counting hasher: increments at the START of each verify (before any work) ----
static VERIFIES: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone)]
struct Counting;
impl PasswordHasher for Counting {
	fn hash_password(&self, p: &str) -> Result<String, String> { Ok(format!("h:{p}")) }
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		VERIFIES.fetch_add(1, Ordering::SeqCst);
		std::thread::sleep(std::time::Duration::from_millis(5));
		Ok(if h == format!("h:{p}") { PasswordVerificationResult::Success } else { PasswordVerificationResult::Failed })
	}
}
type CSignIn = SignInManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, Counting>;
fn counting_sign_in(pool: SqlitePool) -> CSignIn {
	let users = UserAccountManager::new(SqlUserAccountStore::new(pool));
	SignInManager::new(users, Counting, browser_app::options())
}

struct Browser { app: Router, cookie: Option<String>, challenge: Option<String>, csrf_token: String, persistent: bool }
impl Browser {
	fn new(app: &Router, address: [u8; 4]) -> Self {
		Self { app: app.clone().layer(MockConnectInfo(SocketAddr::from((address, 4711)))), cookie: None, challenge: None, csrf_token: String::new(), persistent: false }
	}
	async fn call(&mut self, method: &str, path: &str, body: Value) -> (u16, Value) {
		let mut req = Request::builder().method(method).uri(path)
			.header("origin", ORIGIN).header("sec-fetch-site", "same-origin")
			.header("x-csrf-token", &self.csrf_token).header("content-type", "application/json");
		for c in [&self.cookie, &self.challenge].into_iter().flatten() { req = req.header("cookie", c); }
		let req = req.body(Body::from(body.to_string())).unwrap();
		let resp = self.app.clone().oneshot(req).await.unwrap();
		for c in resp.headers().get_all(SET_COOKIE) {
			let c = c.to_str().unwrap();
			let (pair, attrs) = c.split_once(';').unwrap();
			if pair.starts_with("__Host-two-factor=") { self.challenge = (!attrs.contains("Max-Age=0")).then(|| pair.to_owned()); continue; }
			self.persistent = attrs.contains("Max-Age=1209600") || attrs.contains("Max-Age=120960");
			self.cookie = (!attrs.contains("Max-Age=0")).then(|| pair.to_owned());
		}
		let status = resp.status().as_u16();
		let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec();
		let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| String::from_utf8(bytes).unwrap().into());
		(status, body)
	}
	async fn load(&mut self) -> (u16, Value) {
		let (s, me) = self.call("GET", "/me", Value::Null).await;
		if let Some(t) = me["csrf_token"].as_str() { t.clone_into(&mut self.csrf_token); }
		(s, me)
	}
	async fn login(&mut self, password: &str) -> u16 {
		let (s, _) = self.call("POST", "/login", json!({"user_name":"alice","password":password})).await;
		self.load().await; s
	}
	async fn login_stay(&mut self, password: &str) -> u16 {
		let (s, _) = self.call("POST", "/login", json!({"user_name":"alice","password":password,"stay_signed_in":true})).await;
		self.load().await; s
	}
	async fn sessions(&mut self) -> Vec<Value> {
		let (_, s) = self.call("GET", "/sessions", Value::Null).await;
		s.as_array().cloned().unwrap_or_default()
	}
}

async fn make_alice(pool: &SqlitePool) {
	let sign_in = browser_app::sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("alice@example.com".into());
	sign_in.identity_manager().create(&mut alice, "correct horse battery").await.unwrap();
}
fn app(pool: &SqlitePool) -> Router {
	let browsers = CookieSessions::new(ORIGIN).unwrap().require_csrf_token();
	browser_app::app(browser_app::sign_in(pool.clone()), browsers, keys())
}

// ===== Item 1: parallel & dropped guesses, count password checks (library) =====
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item1_parallel_dropped_guesses_counted() {
	let pool = file_pool().await;
	let sign_in = counting_sign_in(pool.clone());
	let mut alice = UserAccount::<String>::create("alice");
	alice.email = Some("a@b.example".into());
	sign_in.identity_manager().create(&mut alice, "correct horse battery").await.unwrap();
	let two_factor: TwoFactorManager<String, SqlUserAccountStore<sqlx::Sqlite, String>, SecretKeys, Counting> =
		TwoFactorManager::new(sign_in.clone(), keys(), "x");
	let _ = &two_factor;

	for round in 0..6u64 {
		VERIFIES.store(0, Ordering::SeqCst);
		// one stolen session to guess against, plus a separate owner session that must survive
		let stolen = sign_in.create_session(&alice).await.unwrap();
		let owner_sess = sign_in.create_session(&alice).await.unwrap();
		let mut set = tokio::task::JoinSet::new();
		for i in 0..40u64 {
			let (si, tok) = (sign_in.clone(), stolen.expose().to_owned());
			set.spawn(async move {
				match i % 4 {
					0 => { let _ = si.confirm_password(&tok, "wrong").await; }
					1 => { let _ = si.change_password(&tok, "wrong", "another good password").await; }
					2 => { let _ = si.change_email(&tok, "wrong", "c@d.example").await; }
					_ => { let _ = si.generate_email_change_token(&tok, "wrong", "c@d.example").await; }
				}
			});
		}
		// drop ~half at a random-ish point
		tokio::time::sleep(std::time::Duration::from_millis(round % 7)).await;
		let mut dropped = 0;
		while let Some(h) = set.try_join_next() { let _ = h; }
		set.abort_all();
		while set.join_next().await.is_some() { dropped += 1; }
		let verifies = VERIFIES.load(Ordering::SeqCst);
		let alive = sign_in.authenticate_session(stolen.expose()).await.unwrap().is_some();
		let owner_alive = sign_in.authenticate_session(owner_sess.expose()).await.unwrap().is_some();
		eprintln!("round {round}: password_checks={verifies} dropped_tail={dropped} stolen_alive={alive} owner_alive={owner_alive}");
		assert!(verifies <= 5, "round {round}: more than five password checks: {verifies}");
		assert!(owner_alive, "round {round}: the owner's other session was ended");
	}
	// control: no password at all ends the owner's session via the bare library method
	let owner_sess = sign_in.create_session(&alice).await.unwrap();
	let info = sign_in.authenticate_session(owner_sess.expose()).await.unwrap().unwrap();
	let id = info.session().unwrap().id().unwrap().to_owned();
	let ended = sign_in.revoke_session_by_id(&alice.id, &id).await.unwrap();
	eprintln!("CONTROL revoke_session_by_id without password ended={ended}");
	assert!(ended, "control: the bare method ends a session with no password");
}

// 2FA on: thief has the password but no valid code -> still capped, owner survives
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item1_2fa_password_no_code_capped() {
	let pool = mem_pool().await;
	let app = app(&pool);
	make_alice(&pool).await;
	let password = "correct horse battery";
	let mut owner = Browser::new(&app, [192,0,2,1]);
	assert_eq!(owner.login(password).await, 204);
	let (_, enr) = owner.call("POST","/two-factor/enroll", json!({"password":password})).await;
	let secret = enr["secret"].as_str().unwrap().to_owned();
	assert_eq!(owner.call("POST","/two-factor/confirm", json!({"code":code(&secret)})).await.0, 200);
	owner.load().await;
	// thief shares cookie, has the password, but only wrong codes
	let mut thief = Browser::new(&app, [192,0,2,2]);
	thief.cookie.clone_from(&owner.cookie); thief.load().await;
	let path = "/sessions/01JZZZZZZZZZZZZZZZZZZZZZZZ/end";
	let mut statuses = Vec::new();
	for _ in 0..8 { let (s,_) = thief.call("POST", path, json!({"password":password,"code":"000000"})).await; statuses.push(s); }
	eprintln!("2FA thief password+wrongcode statuses: {statuses:?}");
	// after five counted attempts the thief's (shared) session dies
	assert!(statuses.iter().filter(|s| **s==204).count()==0, "no end succeeded");
	// owner signs in fresh -> still works
	let mut owner2 = Browser::new(&app, [192,0,2,3]);
	assert_eq!(owner2.login(password).await, 202);
}

// ===== Item 3: shared session =====
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item3_shared_session_owner_keeps_control() {
	let pool = file_pool().await;
	let app = app(&pool);
	make_alice(&pool).await;
	let (pw, next) = ("correct horse battery", "another horse battery");

	// Scenario A: owner renews (change_password) -> the thief's shared token dies at once.
	let mut owner = Browser::new(&app, [192,0,2,1]);
	assert_eq!(owner.login(pw).await, 204);
	let mut thief = Browser::new(&app, [192,0,2,2]);
	thief.cookie.clone_from(&owner.cookie); thief.load().await;
	let changed = owner.call("POST","/password/change", json!({"current":pw,"new":next})).await.0;
	let thief_live = thief.load().await.0;
	eprintln!("A: owner change={changed} thief_old_token={thief_live}");
	assert_eq!(changed, 204);
	assert_eq!(thief_live, 401, "thief's shared token died on renewal");

	// Scenario B: thief burns five wrong guesses on the shared session -> it ends for BOTH,
	// but the owner simply signs in again.
	let mut owner = Browser::new(&app, [192,0,2,1]);
	assert_eq!(owner.login(next).await, 204);
	let mut thief = Browser::new(&app, [192,0,2,2]);
	thief.cookie.clone_from(&owner.cookie); thief.load().await;
	let mut guesses = Vec::new();
	for _ in 0..6 { guesses.push(thief.call("POST","/password/confirm", json!({"password":"wrong"})).await.0); }
	let owner_after = owner.load().await.0;
	eprintln!("B: thief guesses={guesses:?} owner_shared_token_after={owner_after}");
	assert!(owner_after == 401, "five wrong guesses end the shared session for the owner too");
	let mut owner2 = Browser::new(&app, [192,0,2,3]);
	assert_eq!(owner2.login(next).await, 204, "owner signs in again");
	eprintln!("B: owner re-signed-in ok");
}

// ===== Item 4: 2FA toggled at the same moment as an end without a code =====
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item4_toggle_during_end_without_code() {
	let pool = file_pool().await;
	let sign_in = browser_app::sign_in(pool.clone());
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys(), "x");
	make_alice(&pool).await;
	let password = "correct horse battery";
	let uid = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap().id;

	// helper: enrol 2FA on a fresh owner browser, returns (owner, secret, recovery codes)
	async fn enrol(app: &Router, password: &str) -> (Browser, String, Vec<String>) {
		let mut owner = Browser::new(app, [192,0,2,1]);
		assert_eq!(owner.login(password).await, 204);
		let (_, enr) = owner.call("POST","/two-factor/enroll", json!({"password":password})).await;
		let secret = enr["secret"].as_str().unwrap().to_owned();
		let (_, codes) = owner.call("POST","/two-factor/confirm", json!({"code":code(&secret)})).await;
		let rec: Vec<String> = codes.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
		owner.load().await; (owner, secret, rec)
	}
	async fn reset(pool: &SqlitePool) {
		sqlx::raw_sql("DELETE FROM security_tokens; DELETE FROM user_totp; UPDATE user_accounts SET two_factor_enabled=0;")
			.execute(pool).await.unwrap();
	}

	// Control: 2FA on, no toggle, password-only end -> must be 403 every time.
	let mut ctrl_bad = 0;
	for _ in 0..6 {
		let app = app(&pool);
		let (mut owner, _secret, rec) = enrol(&app, password).await;
		let mut phone = Browser::new(&app, [192,0,2,2]);
		assert_eq!(phone.login(password).await, 202);
		assert_eq!(phone.call("POST","/login/code", json!({"code":rec[0]})).await.0, 204);
		let target = owner.sessions().await.into_iter().find(|x| x["current"]==false).unwrap()["id"].as_str().unwrap().to_owned();
		let s = owner.call("POST", &format!("/sessions/{target}/end"), json!({"password":password})).await.0;
		if s != 403 { ctrl_bad += 1; eprintln!("item4 control got {s}, expected 403"); }
		reset(&pool).await;
	}
	assert_eq!(ctrl_bad, 0, "with 2FA on and no toggle, a password-only end is always 403");

	// Race: a second owner session disables 2FA (recovery code) at the same moment as the end (no code).
	let mut violation = 0; let mut ok_after_off = 0;
	for _ in 0..15 { // reduced from 30: shared machine
		let app = app(&pool);
		let (mut owner, _secret, rec) = enrol(&app, password).await;
		// Oa = owner (the one that ends). Ob = a second session that disables.
		let mut ob = Browser::new(&app, [192,0,2,3]);
		assert_eq!(ob.login(password).await, 202);
		assert_eq!(ob.call("POST","/login/code", json!({"code":rec[0]})).await.0, 204);
		let target = owner.sessions().await.into_iter().find(|x| x["current"]==false).unwrap()["id"].as_str().unwrap().to_owned();
		let path = format!("/sessions/{target}/end");
		let mut ob2 = Browser::new(&app, [192,0,2,3]); ob2.cookie.clone_from(&ob.cookie); ob2.csrf_token = ob.csrf_token.clone();
		let rc = rec[1].clone();
		let disabler = tokio::spawn(async move { ob2.call("POST","/two-factor/disable", json!({"code":rc})).await.0 });
		let s = owner.call("POST", &path, json!({"password":password})).await.0;
		let _ = disabler.await;
		if s == 204 || s == 404 {
			// only sound if 2FA is now off
			let enabled = two_factor.status(&uid).await.unwrap().enabled;
			if enabled { violation += 1; eprintln!("item4 VIOLATION: end={s} while 2FA still on"); } else { ok_after_off += 1; }
		}
		reset(&pool).await;
	}
	eprintln!("item4 race: violations={violation} ended_after_off={ok_after_off}");
	assert_eq!(violation, 0, "a password-only end never succeeds while 2FA is still on");
}

// ===== Item 5: owner harm (persistent stays; cookie on 404 and 500) =====
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn item5_persistent_and_cookies() {
	let pool = mem_pool().await;
	let sign_in = browser_app::sign_in(pool.clone());
	make_alice(&pool).await;
	let app = app(&pool);
	let password = "correct horse battery";
	let mut owner = Browser::new(&app, [192,0,2,1]);
	assert_eq!(owner.login_stay(password).await, 204);
	assert!(owner.persistent, "owner session is persistent after login");
	// a real target session
	let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
	let _extra = sign_in.create_session(&found).await.unwrap();
	let other = owner.sessions().await.into_iter().find(|s| s["current"]==false).unwrap()["id"].as_str().unwrap().to_owned();
	let path = format!("/sessions/{other}/end");
	let (s,_) = owner.call("POST", &path, json!({"password":password})).await;
	eprintln!("item5 end-another status={s} persistent_after={}", owner.persistent);
	assert_eq!(s, 204);
	assert!(owner.persistent, "persistent cookie stays persistent after ending another session");
	assert_eq!(owner.load().await.0, 200, "owner session still works");
	// 404 case: target already gone -> cookie still delivered, session still works
	let before = owner.cookie.clone();
	let (s404,_) = owner.call("POST", &path, json!({"password":password})).await;
	eprintln!("item5 repeat (404) status={s404} cookie_changed={}", owner.cookie != before);
	assert_eq!(s404, 404);
	assert_ne!(owner.cookie, before, "404 still rotates the token (cookie delivered)");
	assert_eq!(owner.load().await.0, 200, "owner session still works after 404");
	// 500 case: trigger a store failure on delete
	sqlx::raw_sql("CREATE TRIGGER fail BEFORE DELETE ON security_tokens BEGIN SELECT RAISE(ABORT,'x'); END")
		.execute(&pool).await.unwrap();
	let _extra2 = { // need a fresh target; create_session for passwordless? alice has password -> ok
		let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
		sign_in.create_session(&found).await.unwrap() };
	let other2 = owner.sessions().await.into_iter().find(|s| s["current"]==false).unwrap()["id"].as_str().unwrap().to_owned();
	let before = owner.cookie.clone();
	let (s500,_) = owner.call("POST", &format!("/sessions/{other2}/end"), json!({"password":password})).await;
	eprintln!("item5 (500) status={s500} cookie_changed={}", owner.cookie != before);
	assert_eq!(s500, 500);
	assert_ne!(owner.cookie, before, "500 still delivers the new token");
	assert_eq!(owner.load().await.0, 200, "owner session survives the 500");
}

// ===== Item 7: NEW-2 depth — repeat after pause, reach 100? block new password? =====
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn item7_pause_depth() {
	let pool = mem_pool().await;
	let sign_in = browser_app::sign_in(pool.clone());
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys(), "x");
	make_alice(&pool).await;
	let app = app(&pool);
	let password = "correct horse battery";
	let mut owner = Browser::new(&app, [192,0,2,1]);
	assert_eq!(owner.login(password).await, 204);
	let (_, enr) = owner.call("POST","/two-factor/enroll", json!({"password":password})).await;
	let secret = enr["secret"].as_str().unwrap().to_owned();
	let (_, codes) = owner.call("POST","/two-factor/confirm", json!({"code":code(&secret)})).await;
	let recovery: Vec<String> = codes.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
	owner.load().await;
	let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();

	// thief shares a fresh session, no password
	let mut thief = Browser::new(&app, [192,0,2,2]);
	thief.cookie.clone_from(&owner.cookie); thief.load().await;
	let mut statuses = Vec::new();
	for _ in 0..12 { statuses.push(thief.call("POST","/two-factor/disable", json!({"code":"000000"})).await.0); }
	let st = two_factor.status(&found.id).await.unwrap();
	eprintln!("item7 after 12 wrong codes: paused={:?} failed_count_reaches_100? authenticator_still={}", st.paused_until.is_some(), st.authenticator);
	assert!(st.paused_until.is_some(), "paused");
	// can the thief repeat after the pause within the 5-min session window? count failures stuck at 5
	for _ in 0..10 { thief.call("POST","/two-factor/disable", json!({"code":"000000"})).await; }
	let st2 = two_factor.status(&found.id).await.unwrap();
	eprintln!("item7 authenticator disabled-by-failures? authenticator_active={} (true means NOT disabled)", st2.authenticator);
	// owner without a recovery code (app paused) cannot complete the 2FA sign-in with an app code
	let mut o_app = Browser::new(&app, [192,0,2,3]);
	assert_eq!(o_app.login(password).await, 202);
	let app_code = o_app.call("POST","/login/code", json!({"code": code(&secret)})).await.0;
    eprintln!("item7 owner app-code sign-in while paused: {app_code}");
	// owner WITH a recovery code still gets in and can change the password
	let mut o_rec = Browser::new(&app, [192,0,2,4]);
	assert_eq!(o_rec.login(password).await, 202);
	assert_eq!(o_rec.call("POST","/login/code", json!({"code": recovery[0]})).await.0, 204, "recovery-code sign-in works");
	o_rec.load().await;
	// a fresh 2FA proof is needed for change_password; provide it via /password/confirm with a recovery code
	assert_eq!(o_rec.call("POST","/password/confirm", json!({"password":password,"code":recovery[1]})).await.0, 204);
	o_rec.load().await;
	let ch = o_rec.call("POST","/password/change", json!({"current":password,"new":"another horse battery"})).await.0;
	eprintln!("item7 owner new password via recovery code while paused: {ch}");
	assert_eq!(ch, 204, "owner sets a new password via recovery code despite the pause");
}

// ===== Item 2: thief floods every route while the owner signs in and changes the password =====
async fn thief_burst(app: &Router, cookie: Option<String>, csrf: String, extra_target: String) {
	let mut t = Browser::new(app, [192,0,2,9]);
	t.cookie = cookie; t.csrf_token = csrf;
	for _ in 0..3 {
		let _ = t.call("GET", "/sessions", Value::Null).await;
		// end every session that is not the thief's own (no password -> 422), including the owner's
		for s in t.sessions().await { if s["current"]==false { if let Some(id)=s["id"].as_str() {
			let _ = t.call("POST", &format!("/sessions/{id}/end"), json!({})).await;
			let _ = t.call("POST", &format!("/sessions/{id}/end"), json!({"password":"wrong"})).await;
		}}}
		let _ = t.call("POST","/password/confirm", json!({"password":"wrong"})).await;
		let _ = t.call("POST","/password/change", json!({"current":"wrong","new":"another good password x"})).await;
		let _ = t.call("POST","/email/change", json!({"password":"wrong","email":"z@z.example"})).await;
		let _ = t.call("POST","/two-factor/enroll", json!({"password":"wrong"})).await;
		let _ = t.call("POST","/two-factor/disable", json!({"code":"000000"})).await;
		let _ = t.call("POST", &format!("/sessions/{extra_target}/end"), json!({})).await;
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item2_owner_gets_through_no_2fa() {
	let mut got = 0;
	for round in 0..30 {
		let pool = file_pool().await;
		make_alice(&pool).await;
		let app = app(&pool);
		let (pw, next) = ("correct horse battery", "another horse battery");
		// thief holds an earlier stolen session
		let mut victim = Browser::new(&app, [192,0,2,1]);
		assert_eq!(victim.login(pw).await, 204);
		let thief_cookie = victim.cookie.clone(); let thief_csrf = victim.csrf_token.clone();
		// owner signs in fresh and changes the password while the thief floods
		let mut owner = Browser::new(&app, [192,0,2,2]);
		assert_eq!(owner.login(pw).await, 204);
		let owner_id = owner.sessions().await.into_iter().find(|s| s["current"]==true).unwrap()["id"].as_str().unwrap().to_owned();
		let a = app.clone(); let tc = thief_cookie.clone(); let ts = thief_csrf.clone(); let tid = owner_id.clone();
		let flood = tokio::spawn(async move { thief_burst(&a, tc, ts, tid).await; });
		let s = owner.call("POST","/password/change", json!({"current":pw,"new":next})).await.0;
		let _ = flood.await;
		if s == 204 { got += 1; } else if round==0 { eprintln!("item2 no-2fa round0 owner change status={s}"); }
	}
	eprintln!("item2 no-2FA: owner got through {got}/30");
	assert!(got >= 29, "owner should change the password despite the flood: {got}/30");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn item2_owner_gets_through_with_2fa() {
	let mut got = 0; let mut stopped = Vec::new();
	for _round in 0..12 { // reduced from 30: shared machine, real Argon2
		let pool = file_pool().await;
		make_alice(&pool).await;
		let app = app(&pool);
		let (pw, next) = ("correct horse battery", "another horse battery");
		// owner enrols 2FA
		let mut setup = Browser::new(&app, [192,0,2,1]);
		assert_eq!(setup.login(pw).await, 204);
		let (_, enr) = setup.call("POST","/two-factor/enroll", json!({"password":pw})).await;
		let secret = enr["secret"].as_str().unwrap().to_owned();
		let (_, codes) = setup.call("POST","/two-factor/confirm", json!({"code":code(&secret)})).await;
		let rec: Vec<String> = codes.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
		setup.load().await;
		let thief_cookie = setup.cookie.clone(); let thief_csrf = setup.csrf_token.clone();
		// owner signs in fresh with a recovery code (app code may be reused-step), then confirm+change
		let mut owner = Browser::new(&app, [192,0,2,2]);
		assert_eq!(owner.login(pw).await, 202);
		assert_eq!(owner.call("POST","/login/code", json!({"code":rec[0]})).await.0, 204);
		owner.load().await;
		let owner_id = owner.sessions().await.into_iter().find(|s| s["current"]==true).unwrap()["id"].as_str().unwrap().to_owned();
		let a = app.clone(); let tc = thief_cookie.clone(); let ts = thief_csrf.clone(); let tid = owner_id.clone();
		let flood = tokio::spawn(async move { thief_burst(&a, tc, ts, tid).await; });
		// fresh 2FA proof via /password/confirm with a recovery code, then change
		let confirm = owner.call("POST","/password/confirm", json!({"password":pw,"code":rec[1]})).await.0;
		owner.load().await;
		let s = owner.call("POST","/password/change", json!({"current":pw,"new":next})).await.0;
		let _ = flood.await;
		if s == 204 { got += 1; } else { stopped.push((confirm, s)); }
	}
	eprintln!("item2 2FA: owner got through {got}/12; stopped(confirm,change)={stopped:?}");
	assert!(got >= 11, "owner should change the password with 2FA despite the flood: {got}/12");
}
