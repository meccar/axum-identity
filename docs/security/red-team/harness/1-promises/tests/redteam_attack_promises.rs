#![cfg(all(feature = "sqlite", feature = "mfa"))]
//! Independent red-team PoC for the two promises. Not a regression test; it PRINTS verdicts with the
//! observed error variants so the output itself is the evidence.
#![allow(clippy::all, clippy::pedantic)]

use std::sync::Arc;

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::security::totp;
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	AuthMethod, IdentityError, IdentityOptions, SecondFactor, SecretKeys, SessionStart,
	SignInManager, TIdentityManager, TwoFactorManager, UserAccount, UserAccountManager,
};
use sqlx::SqlitePool;

#[derive(Debug, Clone)]
struct PlainHasher;
impl PasswordHasher for PlainHasher {
	fn hash_password(&self, p: &str) -> Result<String, String> {
		Ok(format!("plain${p}"))
	}
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		Ok(if h == format!("plain${p}") {
			PasswordVerificationResult::Success
		} else {
			PasswordVerificationResult::Failed
		})
	}
}

const PW: &str = "correct horse battery staple";
const NEWPW: &str = "a different strong passphrase 9";

type Store = SqlUserAccountStore<sqlx::Sqlite, String>;
type SIM = SignInManager<String, Store, PlainHasher>;
type TFM = TwoFactorManager<String, Store, SecretKeys, PlainHasher>;

fn base32_decode(s: &str) -> Vec<u8> {
	const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	let mut bits = 0u32;
	let mut nbits = 0u32;
	let mut out = Vec::new();
	for c in s.bytes() {
		let v = A.iter().position(|&x| x == c).unwrap() as u32;
		bits = (bits << 5) | v;
		nbits += 5;
		if nbits >= 8 {
			nbits -= 8;
			out.push((bits >> nbits) as u8);
		}
	}
	out
}

async fn setup() -> (SqlitePool, SIM, TFM) {
	let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	let users = UserAccountManager::new(Store::new(pool.clone()));
	let sign_in = SignInManager::new(users, PlainHasher, IdentityOptions::default());
	let keys = SecretKeys::new("example", &SecretKeys::generate_key()).unwrap();
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "Red team");
	(pool, sign_in, two_factor)
}

async fn make_user(sign_in: &SIM, name: &str) -> UserAccount<String> {
	let mut u = UserAccount::<String>::create(name);
	u.email = Some(format!("{name}@example.com"));
	u.email_confirmed = false;
	sign_in.identity_manager().create(&mut u, PW).await.unwrap();
	sign_in
		.authenticate(name, PW, true)
		.await
		.unwrap()
		.user
		.unwrap()
}

async fn fresh_session(sign_in: &SIM, user: &UserAccount<String>) -> String {
	sign_in
		.create_session_with(user, SessionStart::new([AuthMethod::Password]))
		.await
		.unwrap()
		.expose()
		.to_owned()
}

/// Enrol a real authenticator for `name` and return (full 2FA session token, raw secret, recovery codes).
async fn enrol_2fa(
	sign_in: &SIM,
	tf: &TFM,
	name: &str,
) -> (UserAccount<String>, String, Vec<u8>, Vec<String>) {
	let user = make_user(sign_in, name).await;
	let sess = fresh_session(sign_in, &user).await;
	let enrol = tf.begin_enrollment(&sess, PW, None).await.unwrap();
	let secret = base32_decode(enrol.secret.expose());
	let code = totp::code_at(&secret, totp::step_at(now()));
	let enabled = tf.confirm_enrollment(&sess, &code).await.unwrap();
	let recovery: Vec<String> = enabled
		.recovery_codes
		.iter()
		.map(|c| c.expose().to_owned())
		.collect();
	// Reload user (now two_factor_enabled, new stamp) and mint a real 2FA session via challenge.
	let user = sign_in
		.identity_manager()
		.find_by_id(&user.id)
		.await
		.unwrap()
		.unwrap();
	let challenge = tf.start_challenge(&user).await.unwrap();
	// Next step: the enrollment above already consumed step_at(now).
	let code = totp::code_at(&secret, totp::step_at(now()) + 1);
	let full = tf
		.complete_sign_in(challenge.expose(), SecondFactor::Code(&code), false)
		.await
		.unwrap()
		.session
		.unwrap()
		.expose()
		.to_owned();
	(user, full, secret, recovery)
}

fn now() -> i64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs() as i64
}

// ========================= PROMISE 1 =========================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise1_non_2fa_stolen_session_no_password() {
	let (pool, sign_in, tf) = setup().await;
	let victim = make_user(&sign_in, "alice").await;
	let owner_sess = fresh_session(&sign_in, &victim).await;
	let stolen = fresh_session(&sign_in, &victim).await; // attacker's stolen fresh cookie
	let bad = "attacker-guess";

	let r = tf.begin_enrollment(&stolen, bad, None).await;
	println!("P1/non2fa begin_enrollment(no pw)      => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = sign_in
		.change_email(&stolen, bad, "evil@attacker.test")
		.await;
	println!("P1/non2fa change_email(no pw)          => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = sign_in
		.generate_email_change_token(&stolen, bad, "evil@attacker.test")
		.await;
	println!("P1/non2fa gen_email_change_token(no pw)=> {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = sign_in.change_password(&stolen, bad, NEWPW).await;
	println!("P1/non2fa change_password(no pw)       => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	// Owner's independent session is untouched, and still controls the account.
	let who = sign_in.find_session_user(&owner_sess).await.unwrap();
	assert!(who.is_some());
	let reloaded = sign_in
		.identity_manager()
		.find_by_id(&victim.id)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(reloaded.email.as_deref(), Some("alice@example.com"));
	assert!(!reloaded.two_factor_enabled);
	println!("P1/non2fa VERDICT: BLOCKED (stolen fresh session + no password cannot take over)");
	pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise1_attempt_counter_cannot_be_evaded_by_parallelism() {
	let (pool, sign_in, _tf) = setup().await;
	let victim = make_user(&sign_in, "bob").await;
	let owner_sess = fresh_session(&sign_in, &victim).await;
	let stolen = Arc::new(fresh_session(&sign_in, &victim).await);

	// 50 parallel wrong-password change_password attempts on the ONE stolen session.
	let mut handles = Vec::new();
	for i in 0..50 {
		let sign_in = sign_in.clone();
		let stolen = Arc::clone(&stolen);
		handles.push(tokio::spawn(async move {
			sign_in
				.change_password(&stolen, &format!("wrong-{i}"), NEWPW)
				.await
				.err()
		}));
	}
	let mut mismatch = 0;
	let mut invalid = 0;
	for h in handles {
		match h.await.unwrap() {
			Some(IdentityError::PasswordMismatch) => mismatch += 1,
			Some(IdentityError::InvalidToken) => invalid += 1,
			other => panic!("unexpected: {other:?}"),
		}
	}
	println!("P1 counter: PasswordMismatch={mismatch} InvalidToken(session dead)={invalid}");
	// At most 5 hashes are ever reachable; the rest see a dead session.
	assert!(
		mismatch <= 5,
		"more than 5 password checks slipped through: {mismatch}"
	);
	// Stolen session is now dead.
	let dead = sign_in.change_password(&stolen, PW, NEWPW).await;
	println!("P1 counter: stolen session after burst => {dead:?}");
	assert!(matches!(dead, Err(IdentityError::InvalidToken)));
	// Owner's session still alive and password unchanged.
	let r = sign_in.change_password(&owner_sess, PW, NEWPW).await;
	println!(
		"P1 counter: owner change_password      => {}",
		if r.is_ok() { "Ok" } else { "ERR" }
	);
	assert!(r.is_ok(), "owner lost control: {r:?}");
	println!("P1 counter VERDICT: BLOCKED (<=5 checks, stolen session self-destructs, owner safe)");
	pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise1_2fa_stolen_session_no_password_no_device() {
	let (pool, sign_in, tf) = setup().await;
	let (victim, full, _secret, _rec) = enrol_2fa(&sign_in, &tf, "carol").await;
	// `full` is a real 2FA session (Password+SecondFactor, fresh). Treat it as STOLEN.
	let bad = "attacker-guess";

	let r = tf.disable(&full, SecondFactor::Code("000000")).await;
	println!("P1/2fa disable(wrong code)      => {r:?}");
	assert!(matches!(r, Err(IdentityError::InvalidCode)));

	let r = tf
		.disable(&full, SecondFactor::RecoveryCode("0000-0000-0000-0000"))
		.await;
	println!("P1/2fa disable(fake recovery)   => {r:?}");
	assert!(matches!(r, Err(IdentityError::InvalidCode)));

	let r = tf
		.begin_enrollment(&full, bad, Some(SecondFactor::Code("000000")))
		.await;
	println!("P1/2fa begin_enrollment(no pw)  => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = tf
		.confirm_identity(&full, bad, SecondFactor::Code("000000"))
		.await;
	println!("P1/2fa confirm_identity(no pw)  => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = sign_in.change_password(&full, bad, NEWPW).await;
	println!("P1/2fa change_password(no pw)   => {r:?}");
	assert!(matches!(r, Err(IdentityError::PasswordMismatch)));

	let r = tf.regenerate_recovery_codes(&full, "000000").await;
	println!("P1/2fa regenerate_codes(no code)=> {r:?}");
	assert!(matches!(r, Err(IdentityError::InvalidCode)));

	let reloaded = sign_in
		.identity_manager()
		.find_by_id(&victim.id)
		.await
		.unwrap()
		.unwrap();
	assert!(reloaded.two_factor_enabled, "2FA got disabled!");
	println!(
		"P1/2fa VERDICT: BLOCKED (stolen 2FA session w/o password or device cannot weaken 2FA)"
	);
	pool.close().await;
}

// ========================= PROMISE 2 =========================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise2_revoke_vs_confirm_password_no_survivor() {
	let (pool, sign_in, _tf) = setup().await;
	let victim = make_user(&sign_in, "dave").await;
	let rounds = 400usize;
	let mut survivors = 0usize;
	for _ in 0..rounds {
		let token = Arc::new(fresh_session(&sign_in, &victim).await);
		let s1 = sign_in.clone();
		let s2 = sign_in.clone();
		let t = Arc::clone(&token);
		let uid = victim.id.clone();
		let a = tokio::spawn(async move { s1.confirm_password(&t, PW).await.ok() });
		let b = tokio::spawn(async move { s2.revoke_sessions(&uid).await.unwrap() });
		let renewed = a.await.unwrap();
		let _ = b.await.unwrap();
		// Neither the old token nor any renewed token may still authorize.
		let old_live = sign_in.find_session_user(&token).await.unwrap().is_some();
		let new_live = if let Some(tok) = &renewed {
			sign_in
				.find_session_user(tok.expose())
				.await
				.unwrap()
				.is_some()
		} else {
			false
		};
		if old_live || new_live {
			survivors += 1;
		}
		// clean slate
		let _ = sign_in.revoke_sessions(&victim.id).await;
	}
	println!("P2 revoke_vs_confirm_password: rounds={rounds} survivors={survivors}");
	assert_eq!(survivors, 0, "a session survived revoke_sessions");
	println!(
		"P2 VERDICT: BLOCKED (no session survived revoke racing a renewal, {rounds} rounds, sqlite)"
	);
	pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise2_revoke_vs_complete_signin_no_survivor() {
	// Use RECOVERY codes so each completion is a distinct one-shot credential (TOTP would reuse a 30s
	// step across rounds). Build several 2FA users; each recovery code drives one race round.
	let (pool, sign_in, tf) = setup().await;
	let mut pending: Vec<(UserAccount<String>, String)> = Vec::new();
	for i in 0..30 {
		let (user, _full, _secret, rec) = enrol_2fa(&sign_in, &tf, &format!("erin{i}")).await;
		for code in rec {
			pending.push((user.clone(), code));
		}
	}
	let rounds = pending.len();
	let mut survivors = 0usize;
	let mut completed = 0usize;
	for (user, code) in pending {
		let challenge = tf.start_challenge(&user).await.unwrap().expose().to_owned();
		let tf1 = tf.clone();
		let s2 = sign_in.clone();
		let uid = user.id.clone();
		let ch = challenge.clone();
		let a = tokio::spawn(async move {
			tf1.complete_sign_in(&ch, SecondFactor::RecoveryCode(&code), false)
				.await
				.ok()
				.and_then(|att| att.session)
		});
		// Jitter so revoke sometimes starts after completion has grabbed/converted the challenge,
		// exercising the window where a freshly minted session could outlive the revoke.
		let jitter = (completed as u64 * 37 % 400) + 1;
		let b = tokio::spawn(async move {
			tokio::time::sleep(std::time::Duration::from_micros(jitter)).await;
			s2.revoke_sessions(&uid).await.unwrap()
		});
		let made = a.await.unwrap();
		let _ = b.await.unwrap();
		if let Some(tok) = &made {
			completed += 1;
			if sign_in
				.find_session_user(tok.expose())
				.await
				.unwrap()
				.is_some()
			{
				survivors += 1;
			}
		}
		let _ = sign_in.revoke_sessions(&user.id).await;
	}
	println!(
		"P2 revoke_vs_complete_signin: rounds={rounds} completions={completed} survivors(alive after revoke)={survivors}"
	);
	assert_eq!(
		survivors, 0,
		"a 2FA challenge completed into a session that outlived revoke_sessions"
	);
	println!(
		"P2 VERDICT: BLOCKED (challenge completion never outlived revoke_sessions, {rounds} rounds, sqlite)"
	);
	pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promise2_email_change_token_dies_with_binding_session() {
	// require_confirmed_email OFF path. Owner (knows pw) starts a change token in session S1,
	// then S1 is revoked; a second live session S2 must NOT be able to confirm it.
	let (pool, sign_in, _tf) = setup().await;
	let victim = make_user(&sign_in, "frank").await;
	let s1 = fresh_session(&sign_in, &victim).await;
	let s2 = fresh_session(&sign_in, &victim).await;
	let token = sign_in
		.generate_email_change_token(&s1, PW, "new@example.com")
		.await
		.unwrap()
		.expose()
		.to_owned();
	// Owner signs S1 out (binding session ends).
	assert!(sign_in.revoke_session(&s1).await.unwrap());
	let r = sign_in
		.confirm_email_change(&s2, "new@example.com", &token)
		.await;
	println!("P2 confirm_email_change after binding-session revoked => {r:?}");
	assert!(matches!(r, Err(IdentityError::InvalidToken)));
	let reloaded = sign_in
		.identity_manager()
		.find_by_id(&victim.id)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(reloaded.email.as_deref(), Some("frank@example.com"));
	println!("P2 VERDICT: BLOCKED (email-change token worthless once its binding session ended)");
	pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_find_recently_authenticated_user_accepts_stolen_fresh_session() {
	// The security checklist: "Before something sensitive that has no method of its own, use
	// find_recently_authenticated_user." RT-A10 established that a *stolen fresh session* is "recently
	// authenticated" without the thief knowing the password. So this helper, used as a gate before a
	// host-level set_user_name / set_email (IdentityManager, no password), is satisfied by a thief.
	let (pool, sign_in, tf) = setup().await;

	// (a) non-2FA victim
	let victim = make_user(&sign_in, "gwen").await;
	let stolen = fresh_session(&sign_in, &victim).await;
	let got = sign_in.find_recently_authenticated_user(&stolen).await;
	println!(
		"probe/non2fa find_recently_authenticated_user(stolen, NO password) => {}",
		match &got {
			Ok(u) => format!("Ok(user={})", u.id),
			Err(e) => format!("{e:?}"),
		}
	);
	assert!(
		got.is_ok(),
		"expected the stolen fresh session to pass the fresh-proof gate"
	);

	// Show the consequence a host would hit: IdentityManager::set_user_name takes that user, no password.
	let mut user = got.unwrap();
	let renamed = sign_in
		.identity_manager()
		.set_user_name(&mut user, Some("attacker-chosen"))
		.await;
	println!(
		"probe/non2fa host set_user_name(user from stolen session) => {}",
		if renamed.is_ok() {
			"Ok (victim's username changed with NO password)"
		} else {
			"Err"
		}
	);
	assert!(renamed.is_ok());

	// (b) 2FA victim: a stolen full session also carries SecondFactor, so it ALSO passes.
	let (victim2, full, _s, _r) = enrol_2fa(&sign_in, &tf, "heidi").await;
	let got2 = sign_in.find_recently_authenticated_user(&full).await;
	println!(
		"probe/2fa   find_recently_authenticated_user(stolen full, NO password) => {}",
		match &got2 {
			Ok(u) => format!("Ok(user={})", u.id),
			Err(e) => format!("{e:?}"),
		}
	);
	assert!(
		got2.is_ok(),
		"stolen 2FA session (Password+SecondFactor, fresh) passes the gate too"
	);
	let _ = victim2;

	println!(
		"probe VERDICT: find_recently_authenticated_user is satisfied by a stolen fresh session \
		(no password). The crate's OWN takeover methods add a password check on top (RT-A10); a host that \
		uses this helper alone to gate a sensitive IdentityManager write is exposed."
	);
	pool.close().await;
}
