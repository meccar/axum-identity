//! Part 1 against the library, on every database, and the reset by mail of part 3.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum_identity::core::abstractions::PasswordVerificationResult;
use axum_identity::*;
use rand::Rng;
use sqlx::Database;

use crate::backend::Db;
use crate::common::*;
use crate::races::*;

#[derive(Clone)]
struct Counting { inner: FastHasher, checks: Arc<AtomicUsize>, right: Arc<AtomicUsize> }
impl PasswordHasher for Counting {
	fn hash_password(&self, p: &str) -> Result<String, String> { self.inner.hash_password(p) }
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		self.checks.fetch_add(1, Ordering::SeqCst);
		let r = self.inner.verify_password(p, h);
		if !matches!(r, Ok(PasswordVerificationResult::Failed)) { self.right.fetch_add(1, Ordering::SeqCst); }
		r
	}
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

/// How many guesses one stolen session gives, over all four ways that ask for the password at once.
#[tokio::test(flavor = "multi_thread")]
async fn p1_guesses_in_parallel_and_dropped() {
	let db = db!(migrated());
	for iso in isolations() {
		let pool = pool_for(&db, iso, 16).await;
		for drops in [false, true] {
			let (mut most, mut total, mut alive, mut stores, mut took_over) = (0, 0, 0, 0, 0);
			for _ in 0..40 {
				let checks = Arc::new(AtomicUsize::new(0));
				let h = Counting { inner: fast_hasher(), checks: checks.clone(), right: Arc::default() };
				let s = SignInManager::new(UserAccountManager::new(Users::new(pool.clone())), h, IdentityOptions::default());
				let tf = TwoFactorManager::new(s.clone(), SecretKeys::new("a", &std::array::from_fn(|i| i as u8)).unwrap(), "RT");
				let mut u = UserAccount::<String>::create(format!("u{}", unique()));
				u.email = Some(format!("{}@example.com", unique()));
				s.identity_manager().create(&mut u, PASSWORD).await.unwrap();
				let t = s.create_session_with(&u, SessionStart::new([AuthMethod::Password])).await.unwrap().expose().to_owned();
				checks.store(0, Ordering::SeqCst);
				let mut set = tokio::task::JoinSet::new();
				for i in 0..40usize {
					let (s, tf, t) = (s.clone(), tf.clone(), t.clone());
					let waits = if drops { rand::rng().random_range(1..14) } else { usize::MAX };
					set.spawn(async move {
						let guess = format!("Guess{i}!word");
						let r = give_up(waits, async {
							match i % 4 {
								0 => why(tf.begin_enrollment(&t, &guess, None).await).map(drop),
								1 => why(s.change_email(&t, &guess, "thief@example.org").await).map(drop),
								2 => why(s.generate_email_change_token(&t, &guess, "thief@example.org").await).map(drop),
								_ => why(s.change_password(&t, &guess, "Thief1!Password").await).map(drop),
							}
						}).await;
						r
					});
				}
				while let Some(r) = set.join_next().await {
					match r.unwrap() { Some(Ok(())) => took_over += 1, Some(Err(e)) if e.starts_with("Store") => stores += 1, _ => {} }
				}
				tokio::time::sleep(Duration::from_millis(15)).await;
				let n = checks.load(Ordering::SeqCst);
				most = most.max(n);
				total += n;
				alive += usize::from(s.authenticate_session(&t).await.unwrap().is_some());
				let after = reload_of(&s, &u.id).await;
				assert_eq!((after.email, after.two_factor_enabled), (u.email.clone(), false));
			}
			println!("GUESS {} | {iso} | dropped {drops} | 40 sessions x 40 requests | most checked in one session {most} | checked in all {total} | sessions still alive {alive} | store errors {stores} | successes {took_over}", Db::NAME);
			assert!(most <= 5);
		}
		// The control: the same without a count.
		let s = sign_in(&pool);
		let u = register(&s).await;
		let mut n = 0;
		for i in 0..40 { n += usize::from(s.identity_manager().check_password_async(&u, &format!("Guess{i}!")).await.is_ok()); }
		println!("GUESS CONTROL {} | {iso} | check_password_async without a count: {n} of 40 checked", Db::NAME);
		pool.close().await;
	}
}
async fn reload_of<H: PasswordHasher + Clone + 'static>(s: &SignInManager<String, Users, H>, id: &String) -> UserAccount<String> {
	s.identity_manager().find_by_id(id).await.unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_the_five_minutes() {
	let db = db!(migrated());
	let s = sign_in(&db.pool);
	let tf = two_factor(&s);
	for (age, password) in [(0, PASSWORD), (295, PASSWORD), (302, PASSWORD), (-55, PASSWORD), (-70, PASSWORD), (295, "wrong"), (302, "wrong")] {
		let u = register(&s).await;
		let t = session(&s, &u).await;
		sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {} WHERE user_id = '{}'", now() - age, u.id)).await;
		let a = why(tf.begin_enrollment(&t, password, None).await).map(drop);
		let b = why(s.generate_email_change_token(&t, password, &format!("{}@x.org", unique())).await).map(drop);
		let c = why(tf.confirm_enrollment(&t, "000000").await).map(drop);
		let d = why(s.find_recently_authenticated_user(&t).await).map(drop);
		let e = why(s.change_email(&t, password, &format!("{}@x.org", unique())).await).map(drop);
		println!("AGE {} | proof {age} s old | right password {} | enrol {a:?} | mail token {b:?} | confirm enrolment, wrong code {c:?} | find_recently {d:?} | change_email {e:?}", Db::NAME, password == PASSWORD);
	}
}

/// The thief shares the session in which the owner sets something up.
#[tokio::test(flavor = "multi_thread")]
async fn p1_shared_sessions() {
	let db = db!(migrated());
	let s = sign_in(&db.pool);
	let tf = two_factor(&s);
	let mut t: BTreeMap<&str, u32> = BTreeMap::new();
	for _ in 0..20 {
		// Spoil: five wrong codes.
		let u = register(&s).await;
		let shared = session(&s, &u).await;
		let e = tf.begin_enrollment(&shared, PASSWORD, None).await.unwrap();
		for _ in 0..5 { let _ = tf.confirm_enrollment(&shared, "000000").await; }
		let owner = tf.confirm_enrollment(&shared, &code(e.secret.expose())).await;
		*t.entry("1 spoiled by five wrong codes").or_default() += u32::from(owner.is_err());
		*t.entry("1 and the shared session is over for both").or_default() += u32::from(s.authenticate_session(&shared).await.unwrap().is_none());
		// Take over: the thief tries to replace it.
		let u = register(&s).await;
		let shared = session(&s, &u).await;
		let e = tf.begin_enrollment(&shared, PASSWORD, None).await.unwrap();
		let replaced = tf.begin_enrollment(&shared, "wrong", None).await;
		*t.entry("2 replaced without the password").or_default() += u32::from(replaced.is_ok());
		// Finish: only with a code the thief has seen. Another session of the same user must not do.
		let other = session(&s, &u).await;
		let c = code(e.secret.expose());
		*t.entry("3 finished in another session").or_default() += u32::from(tf.confirm_enrollment(&other, &c).await.is_ok());
		let thief = tf.confirm_enrollment(&shared, &c).await;
		*t.entry("4 finished with a code that the thief saw").or_default() += u32::from(thief.is_ok());
		let codes = thief.unwrap().recovery_codes;
		*t.entry("4 owner's request with the same code fails").or_default() += u32::from(tf.confirm_enrollment(&shared, &c).await.is_err());
		// Is the owner out? They have the password and the device.
		sql(&db.pool, format!("UPDATE user_totp SET last_used_step = NULL WHERE user_id = '{}'", u.id)).await;
		let ch = challenge(&s, &u).await;
		let a = tf.complete_sign_in(&ch, SecondFactor::Code(&code(e.secret.expose())), false).await.unwrap();
		*t.entry("4 owner signs in with password and device").or_default() += u32::from(a.session.is_some());
		assert_eq!(codes.len(), 10);
		// A mail that the owner asked for in a shared session.
		let u = register(&s).await;
		let shared = session(&s, &u).await;
		let new = format!("{}@example.net", unique());
		let mail = s.generate_email_change_token(&shared, PASSWORD, &new).await.unwrap().expose().to_owned();
		let id = mail.rsplit_once('.').unwrap().0.to_owned();
		for guess in [format!("{id}.{}", "0".repeat(64)), id.clone(), mail[..mail.len() - 1].to_owned()] {
			*t.entry("5 confirmed with a made-up token").or_default() += u32::from(s.confirm_email_change(&shared, &new, &guess).await.is_ok());
		}
		*t.entry("5 confirmed for another address").or_default() += u32::from(s.confirm_email_change(&shared, "thief@example.org", &mail).await.is_ok());
		// Someone else's account must not take it, nor use the thief's.
		let v = register(&s).await;
		let vs = session(&s, &v).await;
		*t.entry("5 confirmed for another user").or_default() += u32::from(s.confirm_email_change(&vs, &new, &mail).await.is_ok());
		let owner2 = session(&s, &u).await;
		s.revoke_session(&shared).await.unwrap();
		*t.entry("6 spoiled by ending the session").or_default() += u32::from(s.confirm_email_change(&owner2, &new, &mail).await.is_err());
		// The control: without the thief, the owner's second session can finish it.
		let shared = session(&s, &u).await;
		let mail = s.generate_email_change_token(&shared, PASSWORD, &new).await.unwrap();
		*t.entry("6 CONTROL finished without a thief").or_default() += u32::from(s.confirm_email_change(&owner2, &new, mail.expose()).await.is_ok());
	}
	println!("SHARED {} | 20 rounds | {t:#?}", Db::NAME);
}

/// A thief with a session and one thing seen: a code, or a recovery code.
#[tokio::test(flavor = "multi_thread")]
async fn p1_one_code_seen() {
	let db = db!(migrated());
	let s = sign_in(&db.pool);
	let tf = two_factor(&s);
	let mut t: BTreeMap<&str, u32> = BTreeMap::new();
	let mut add = |k, ok: bool| *t.entry(k).or_default() += u32::from(ok);
	for _ in 0..20 {
		// One code from the app that was not used yet: ten recovery codes of the thief's own.
		let (u, secret, old, stolen) = enrolled(&s).await;
		add("a recovery codes by a recovery code", tf.regenerate_recovery_codes(&stolen, &old[0]).await.is_ok());
		sql(&db.pool, format!("UPDATE user_totp SET last_used_step = NULL, failed_count = 0, retry_after = NULL WHERE user_id = '{}'", u.id)).await;
		let new = tf.regenerate_recovery_codes(&stolen, &code(&secret)).await;
		add("b ten new recovery codes with one seen code", new.is_ok());
		let new = new.unwrap();
		add("b owner's old recovery codes are dead", full_sign_in(&s, &u, &old[1]).await.is_none());
		// The owner signs out everywhere and resets the password. What the thief has stays good.
		s.revoke_sessions(&u.id).await.unwrap();
		let mut fresh = reload(&s, &u).await;
		let r = s.identity_manager().generate_password_reset_token(&fresh).await.unwrap();
		s.identity_manager().reset_password(&mut fresh, r.expose(), OTHER_PASSWORD).await.unwrap();
		add("b thief's session after the reset", s.authenticate_session(&stolen).await.unwrap().is_some());
		let a = s.authenticate(u.user_name.as_deref().unwrap(), OTHER_PASSWORD, true).await.unwrap();
		let ch = tf.start_challenge(&a.needs_second_factor.unwrap()).await.unwrap();
		let a = tf.complete_sign_in(ch.expose(), SecondFactor::RecoveryCode(new[0].expose()), false).await.unwrap();
		add("b thief's recovery codes outlive sign-out everywhere and a reset (second step only)", a.session.is_some());

		// One recovery code: two-factor off, and everyone else signed out.
		let (u, _, codes, stolen) = enrolled(&s).await;
		let owner = full_sign_in(&s, &u, &codes[1]).await.unwrap();
		let off = tf.disable(&stolen, SecondFactor::RecoveryCode(&codes[0])).await;
		add("c two-factor off with one recovery code", off.is_ok());
		let off = off.unwrap().expose().to_owned();
		add("c the owner's other session is over", s.authenticate_session(&owner).await.unwrap().is_none());
		add("c then enrolled own device", tf.begin_enrollment(&off, "wrong", None).await.is_ok());
		add("c then new password", s.change_password(&off, "wrong", OTHER_PASSWORD).await.is_ok());
		add("c then new address", s.change_email(&off, "wrong", "thief@example.org").await.is_ok());
		let a = s.authenticate(u.user_name.as_deref().unwrap(), PASSWORD, true).await.unwrap();
		add("c the owner signs in with the password alone", a.result == SignInResult::Success);
		// Nor does it make the session look fresher.
		let (u, _, codes, stolen) = enrolled(&s).await;
		sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {} WHERE user_id = '{}'", now() - 200, u.id)).await;
		let off = tf.disable(&stolen, SecondFactor::RecoveryCode(&codes[0])).await.unwrap();
		let at = s.authenticate_session(off.expose()).await.unwrap().unwrap().session().unwrap().authenticated_at().unwrap();
		add("d the proof became fresher", now() - at < 190);
		// An old session is refused, whatever code it has.
		let (u, secret, codes, stolen) = enrolled(&s).await;
		sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {} WHERE user_id = '{}'", now() - 302, u.id)).await;
		sql(&db.pool, format!("UPDATE user_totp SET last_used_step = NULL WHERE user_id = '{}'", u.id)).await;
		add("e off in an old session", tf.disable(&stolen, SecondFactor::RecoveryCode(&codes[0])).await.is_ok());
		add("e new codes in an old session", tf.regenerate_recovery_codes(&stolen, &code(&secret)).await.is_ok());
	}
	println!("SEEN {} | 20 rounds | {t:#?}", Db::NAME);
}

/// `change_password` with two-factor on: which proofs do?
#[tokio::test(flavor = "multi_thread")]
async fn p1_new_password_with_two_factor() {
	let db = db!(migrated());
	let s = sign_in(&db.pool);
	for (what, age, methods) in [("both, fresh", 0, "pwd mfa"), ("both, 295 s", 295, "pwd mfa"), ("both, 302 s", 302, "pwd mfa"), ("password only, fresh", 0, "pwd"), ("unknown method", 0, "x"), ] {
		let (u, _, _, t) = enrolled(&s).await;
		sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {}, auth_methods = '{methods}' WHERE user_id = '{}'", now() - age, u.id)).await;
		let e = why(s.change_email(&t, PASSWORD, &format!("{}@x.org", unique())).await).map(drop);
		let (u2, _, _, t2) = enrolled(&s).await;
		sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {}, auth_methods = '{methods}' WHERE user_id = '{}'", now() - age, u2.id)).await;
		let r = why(s.change_password(&t2, PASSWORD, OTHER_PASSWORD).await).map(drop);
		println!("2FA-PW {} | {what} | SignInManager::change_password {r:?} | change_email {e:?}", Db::NAME);
	}
	// With the user instead of the session, nobody asks for the second factor.
	let (u, _, _, t) = enrolled(&s).await;
	let mut u = reload(&s, &u).await;
	let r = why(s.identity_manager().change_password(&mut u, PASSWORD, OTHER_PASSWORD).await);
	println!("2FA-PW {} | IdentityManager::change_password, no proof at all | {r:?}", Db::NAME);
	// Without two-factor, an old session and the password are enough.
	let u = register(&s).await;
	let t = session(&s, &u).await;
	sql(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {} WHERE user_id = '{}'", now() - 9000, u.id)).await;
	let r = why(s.change_password(&t, "wrong", OTHER_PASSWORD).await).map(drop);
	let r2 = why(s.change_password(&t, PASSWORD, OTHER_PASSWORD).await).map(drop);
	println!("2FA-PW {} | off, session 9000 s old | wrong password {r:?} | right {r2:?}", Db::NAME);
}

/// While the owner proves who they are in the session that the thief shares.
#[tokio::test(flavor = "multi_thread")]
async fn p1_profit_from_the_owners_proof() {
	let db = db!(migrated());
	for iso in isolations() {
		let pool = pool_for(&db, iso, 20).await;
		let s = sign_in(&pool);
		let tf = two_factor(&s);
		let mut t: BTreeMap<&str, u32> = BTreeMap::new();
		for i in 0..100 {
			let (u, secret, codes, shared) = enrolled(&s).await;
			// Old, so that only the owner's new proof could help the thief.
			sql(&pool, format!("UPDATE security_tokens SET authenticated_at = {} WHERE user_id = '{}'", now() - 400, u.id)).await;
			let stop = Arc::new(AtomicBool::new(false));
			let mut thieves = tokio::task::JoinSet::new();
			for n in 0..4 {
				let (s, tf, shared, stop) = (s.clone(), tf.clone(), shared.clone(), stop.clone());
				thieves.spawn(async move {
					let (mut got, mut tries) = (0, 0);
					while !stop.load(Ordering::SeqCst) {
						tries += 1;
						got += u32::from(match n { 0 | 1 => s.find_recently_authenticated_user(&shared).await.is_ok(), 2 => tf.disable(&shared, SecondFactor::RecoveryCode("0")).await.is_ok(), _ => tf.regenerate_recovery_codes(&shared, "000000").await.is_ok() });
					}
					(got, tries)
				});
			}
			tokio::time::sleep(Duration::from_millis(3)).await;
			let new = if i % 2 == 0 { tf.confirm_identity(&shared, PASSWORD, SecondFactor::RecoveryCode(&codes[0])).await.map(|_| ()) } else { s.confirm_password(&shared, PASSWORD).await.map(|_| ()) };
			*t.entry("owner's proof accepted").or_default() += u32::from(new.is_ok());
			tokio::time::sleep(Duration::from_millis(3)).await;
			stop.store(true, Ordering::SeqCst);
			while let Some(r) = thieves.join_next().await { let (g, n) = r.unwrap(); *t.entry("thief profited").or_default() += g; *t.entry("thief's requests").or_default() += n; }
			*t.entry("stolen token still works").or_default() += u32::from(s.authenticate_session(&shared).await.unwrap().is_some());
		}
		println!("PROFIT {} | {iso} | 100 rounds | {t:?}", Db::NAME);
		pool.close().await;
	}
}

/// What a host may build on a recent sign-in alone: a first password, and a user name.
#[tokio::test(flavor = "multi_thread")]
async fn p1_a_first_password_after_a_recent_sign_in() {
	let db = db!(migrated());
	let s = sign_in(&db.pool);
	let mut u = register(&s).await;
	s.identity_manager().remove_password(&mut u).await.unwrap();
	let stolen = session(&s, &u).await;
	let mut found = s.find_recently_authenticated_user(&stolen).await.unwrap();
	let r = s.identity_manager().add_password(&mut found, "Thief1!Password").await;
	let a = s.authenticate(u.user_name.as_deref().unwrap(), "Thief1!Password", true).await.unwrap();
	println!("FIRST {} | add_password with the user of find_recently_authenticated_user: {:?}; the thief then signs in: {:?}", Db::NAME, why(r), a.result);
}

/// Part 3: a reset by mail, while the thief does all that a session allows.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_reset_by_mail_gets_the_thief_out() {
	let db = db!(migrated());
	for iso in isolations() {
		let pool = pool_for(&db, iso, 24).await;
		let s = sign_in(&pool);
		for second in [false, true] {
			let mut t: BTreeMap<String, u32> = BTreeMap::new();
			for _ in 0..100 {
				let (u, codes, stolen) = if second { let (u, _, c, st) = enrolled(&s).await; (u, c, st) } else { let u = register(&s).await; let st = session(&s, &u).await; (u, vec![], st) };
				let stop = Arc::new(AtomicBool::new(false));
				let mut thieves = tokio::task::JoinSet::new();
				for n in 0..4 {
					let (s, tf, st, stop, id, name) = (s.clone(), two_factor(&s), stolen.clone(), stop.clone(), u.id.clone(), u.user_name.clone().unwrap());
					thieves.spawn(async move {
						let mut k = 0;
						while !stop.load(Ordering::SeqCst) {
							k += 1;
							match n {
								0 => if s.authenticate_session(&st).await.is_ok_and(|p| p.is_some()) {
									for x in s.list_sessions(&id).await.unwrap_or_default() { let _ = s.revoke_session_by_id(&id, x.id().unwrap_or("-")).await; break; }
								},
								1 => { let _ = tf.confirm_enrollment(&st, "000000").await; tokio::time::sleep(Duration::from_millis(2)).await; }
								2 => { let _ = s.confirm_password(&st, "wrong").await; tokio::time::sleep(Duration::from_millis(2)).await; }
								// Failed sign-ins, which lock the owner out for a while.
								_ => { let _ = s.authenticate(&name, "wrong", true).await; tokio::time::sleep(Duration::from_millis(2)).await; }
							}
						}
						k
					});
				}
				tokio::time::sleep(Duration::from_millis(2)).await;
				let mut found = s.identity_manager().find_by_email(u.email.as_deref().unwrap()).await.unwrap().unwrap();
				let done = match s.identity_manager().generate_password_reset_token(&found).await {
					Ok(token) => why(s.identity_manager().reset_password(&mut found, token.expose(), OTHER_PASSWORD).await),
					Err(e) => why(Err::<(), _>(e)),
				};
				*t.entry(format!("reset {done:?}")).or_default() += 1;
				let alive = s.authenticate_session(&stolen).await.unwrap().is_some() || !s.list_sessions(&u.id).await.unwrap().is_empty();
				*t.entry("a session lives after the reset".into()).or_default() += u32::from(alive);
				stop.store(true, Ordering::SeqCst);
				while let Some(r) = thieves.join_next().await { *t.entry("thief's rounds".into()).or_default() += r.unwrap(); }
				let a = s.authenticate(u.user_name.as_deref().unwrap(), OTHER_PASSWORD, true).await.unwrap();
				*t.entry(format!("then the owner signs in: {:?}/{:?}", a.result, a.failure)).or_default() += 1;
				// What the host may do for a mailbox that is the owner's.
				let mut now = reload(&s, &u).await;
				s.identity_manager().reset_access_failed_count(&mut now).await.unwrap();
				let a = s.authenticate(u.user_name.as_deref().unwrap(), OTHER_PASSWORD, true).await.unwrap();
				let ok = match a.needs_second_factor {
					Some(u) => { let c = two_factor(&s).start_challenge(&u).await.unwrap(); two_factor(&s).complete_sign_in(c.expose(), SecondFactor::RecoveryCode(&codes[0]), false).await.unwrap().session.is_some() }
					None => a.user.is_some(),
				};
				*t.entry("after reset_access_failed_count, the owner is in".into()).or_default() += u32::from(ok);
			}
			println!("RESET {} | {iso} | two-factor {second} | 100 rounds | {t:#?}", Db::NAME);
		}
		pool.close().await;
	}
	// With a recovery code the thief can make one reset token useless, once.
	let s = sign_in(&db.pool);
	let (u, _, codes, stolen) = enrolled(&s).await;
	let mut found = reload(&s, &u).await;
	let token = s.identity_manager().generate_password_reset_token(&found).await.unwrap();
	two_factor(&s).disable(&stolen, SecondFactor::RecoveryCode(&codes[0])).await.unwrap();
	let r = why(s.identity_manager().reset_password(&mut found, token.expose(), OTHER_PASSWORD).await);
	println!("RESET {} | thief with one recovery code turns two-factor off after the mail was sent: {r:?}", Db::NAME);
}
