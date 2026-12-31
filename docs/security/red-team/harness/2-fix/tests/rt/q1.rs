//! Question 1: a fresh stolen session, no password.
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum_identity::{IdentityError, IdentityOptions, SecondFactor, TIdentityManager};
use tokio::task::JoinSet;

use crate::common::{OTHER_PASSWORD, PASSWORD, db, migrated};
use crate::kit::*;

/// A1. Every method that takes a session, with everything a thief could send for the password.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a1_no_password_sweep() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	let user = register(&sign_in, "alice").await;
	let before = reload(&sign_in, &user).await;
	let hash = before.password_hash.clone().unwrap();
	let long = "x".repeat(70_000);
	let guesses = [
		"", " ", "wrong", OTHER_PASSWORD, "strong1!password", "Strong1!Password ",
		" Strong1!Password", "Strong1!Password\0", "\0", &hash, &long, "alice", "alice@example.com",
	];
	let (mut calls, mut broken) = (0, Vec::new());
	for guess in guesses {
		for method in 0..7 {
			let s = session(&sign_in, &user).await;
			let s = s.expose();
			let (label, ok) = match method {
				0 => ("begin_enrollment", two_factor.begin_enrollment(s, guess, None).await.is_ok()),
				1 => ("change_email", sign_in.change_email(s, guess, "t@evil.example").await.is_ok()),
				2 => ("generate_email_change_token", sign_in.generate_email_change_token(s, guess, "t@evil.example").await.is_ok()),
				3 => ("confirm_password", sign_in.confirm_password(s, guess).await.is_ok()),
				4 => ("change_password", sign_in.change_password(s, guess, "Thief3#Password").await.is_ok()),
				5 => ("confirm_enrollment", two_factor.confirm_enrollment(s, "000000").await.is_ok()),
				_ => ("begin_enrollment+code", two_factor.begin_enrollment(s, guess, Some(SecondFactor::Code("000000"))).await.is_ok()),
			};
			calls += 1;
			if ok {
				broken.push(format!("{label} with {:?}", guess.get(..20).unwrap_or(guess)));
			}
		}
	}
	let same = reload(&sign_in, &user).await == before;
	println!("RESULT [{}] A1 sweep: calls={calls} accepted={} account_unchanged={same} {broken:?}", name(), broken.len());
	// Control: with the password each of the three works, so the calls themselves are right.
	let s = session(&sign_in, &reload(&sign_in, &user).await).await;
	if broken.is_empty() {
		two_factor.begin_enrollment(s.expose(), PASSWORD, None).await.unwrap();
		sign_in.generate_email_change_token(s.expose(), PASSWORD, "new@example.com").await.unwrap();
		sign_in.change_email(s.expose(), PASSWORD, "new@example.com").await.unwrap();
		println!("CONTROL [{}] A1: all three accept the right password", name());
	}
	assert!(broken.is_empty() && same, "BROKEN");
}

/// A2. The whole takeover of RT-A10-1, both ways. Success means a finding.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a2_original_takeover() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	let user = register(&sign_in, "alice").await;
	let s = session(&sign_in, &user).await;
	let mut taken = Vec::new();
	if let Ok(e) = two_factor.begin_enrollment(s.expose(), "guess", None).await {
		let on = two_factor.confirm_enrollment(s.expose(), &totp(e.secret.expose())).await;
		let owner = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
		taken.push(format!("two-factor on={} owner_sign_in={:?}", on.is_ok(), owner.result));
	}
	let bob = register(&sign_in, "bob").await;
	let s = session(&sign_in, &bob).await;
	if sign_in.change_email(s.expose(), "guess", "thief@evil.example").await.is_ok() {
		let users = sign_in.identity_manager();
		let mut found = users.find_by_email("thief@evil.example").await.unwrap().unwrap();
		let token = users.generate_password_reset_token(&found).await.unwrap();
		let reset = users.reset_password(&mut found, token.expose(), "Thief3#Password").await;
		taken.push(format!("address moved, password reset={}", reset.is_ok()));
	}
	println!("RESULT [{}] A2 original takeover: {taken:?}", name());
	assert!(taken.is_empty(), "BROKEN");
}

/// A3. How many passwords can be compared through one session: in parallel, over all methods, with
/// requests dropped at random moments, and with a hashing queue that is often full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_a3_guesses_per_session() {
	let db = db!(migrated());
	let pool = wide_pool(&db, 12, "").await;
	for (label, drops, busy) in [("parallel", false, false), ("dropped", true, false), ("busy", false, true)] {
		let window = if name() == "SQLite" { 9_000 } else { 120_000 };
		let mut options = IdentityOptions::default();
		if busy {
			options.hashing.max_concurrent = 1;
			options.hashing.max_waiting = 1;
		}
		let (sign_in, two_factor, compared) = managers_with(&pool, options, 3);
		let user = register(&sign_in, &format!("u{label}")).await;
		let (mut worst, mut total, mut finished, mut alive) = (0, 0, 0, 0);
		let sessions = 25;
		for round in 0..sessions {
			let s = session(&sign_in, &user).await;
			let before = compared.load(Ordering::SeqCst);
			let mut tasks = JoinSet::new();
			for i in 0..30_u64 {
				let (sign_in, two_factor, s) = (sign_in.clone(), two_factor.clone(), s.clone());
				tasks.spawn(async move {
					let s = s.expose();
					let guess = format!("guess {i}");
					let call = async {
						match i % 5 {
							0 => two_factor.begin_enrollment(s, &guess, None).await.is_ok(),
							1 => sign_in.change_email(s, &guess, "t@evil.example").await.is_ok(),
							2 => sign_in.generate_email_change_token(s, &guess, "t@evil.example").await.is_ok(),
							3 => sign_in.confirm_password(s, &guess).await.is_ok(),
							_ => sign_in.change_password(s, &guess, "Thief3#Password").await.is_ok(),
						}
					};
					if drops {
						let after = Duration::from_micros((i * 5003 + round * 1709) % window);
						tokio::time::timeout(after, call).await.is_ok()
					} else {
						call.await;
						true
					}
				});
			}
			while let Some(done) = tasks.join_next().await {
				finished += usize::from(done.unwrap());
			}
			// Dropped comparisons go on in their thread.
			tokio::time::sleep(Duration::from_millis(if drops { 60 } else { 5 })).await;
			let used = compared.load(Ordering::SeqCst) - before;
			worst = worst.max(used);
			total += used;
			alive += usize::from(sign_in.find_session_user(s.expose()).await.unwrap().is_some());
		}
		let stored = reload(&sign_in, &user).await;
		println!(
			"RESULT [{}] A3 {label}: sessions={sessions} requests={} finished={finished} most_compared_in_one_session={worst} compared_in_all={total} sessions_left={alive} access_failed_count={} auto_lockout={:?}",
			name(), sessions * 30, stored.access_failed_count, stored.auto_lockout_end
		);
		assert!(worst <= 5, "BROKEN");
	}
	pool.close().await;
}

/// A4. The owner uses the same session with the right password meanwhile. Does the attempt that is
/// given back to the owner give the thief more guesses?
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_a4_owner_gives_attempts_back() {
	let db = db!(migrated());
	let pool = wide_pool(&db, 12, "").await;
	let (sign_in, two_factor, _) = managers_with(&pool, IdentityOptions::default(), 1);
	let user = register(&sign_in, "alice").await;
	let (mut worst, mut owner_ok) = (0, 0);
	for _ in 0..40 {
		let s = session(&sign_in, &user).await;
		let mut owner = JoinSet::new();
		let mut thief = JoinSet::new();
		for i in 0..24 {
			let (a, b, s) = (sign_in.clone(), two_factor.clone(), s.clone());
			if i % 3 == 0 {
				owner.spawn(async move { b.begin_enrollment(s.expose(), PASSWORD, None).await.is_ok() });
			} else {
				thief.spawn(async move {
					let r = a.confirm_password(s.expose(), &format!("guess {i}")).await;
					matches!(r, Err(IdentityError::PasswordMismatch))
				});
			}
		}
		let mut judged = 0;
		while let Some(r) = thief.join_next().await {
			judged += usize::from(r.unwrap());
		}
		while let Some(r) = owner.join_next().await {
			owner_ok += usize::from(r.unwrap());
		}
		worst = worst.max(judged);
	}
	println!("RESULT [{}] A4 owner alongside: rounds=40 most_wrong_guesses_answered={worst} owner_calls_ok={owner_ok}", name());
	assert!(worst <= 5, "BROKEN");
	pool.close().await;
}

/// A5. Around the limit of 5 minutes, and clocks that disagree.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a5_edge_of_the_fresh_proof() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	let user = register(&sign_in, "alice").await;
	for age in [-3600, -30, 0, 298, 299, 300, 301, 302, 3600] {
		let s = session(&sign_in, &user).await;
		run(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {}", now() - age)).await;
		let kind = |r: Option<IdentityError<sqlx::Error>>| r.map_or("OK".into(), |e| format!("{e:?}"));
		let wrong = kind(two_factor.begin_enrollment(s.expose(), "guess", None).await.err());
		let wrong2 = kind(sign_in.change_email(s.expose(), "guess", "t@evil.example").await.err());
		let right = kind(two_factor.begin_enrollment(s.expose(), PASSWORD, None).await.err());
		println!("RESULT [{}] A5 age={age}: thief_enroll={wrong} thief_email={wrong2} right_password={right}", name());
		assert!(wrong != "OK" && wrong2 != "OK", "BROKEN");
	}
	// A slow hash that passes the limit in the middle does not help without the password.
	let (slow, slow2, _) = managers_with(&db.pool, IdentityOptions::default(), 2500);
	let s = session(&slow, &user).await;
	run(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {}", now() - 299)).await;
	let wrong = slow2.begin_enrollment(s.expose(), "guess", None).await.is_ok();
	println!("RESULT [{}] A5 limit passes while hashing: accepted={wrong}", name());
	assert!(!wrong, "BROKEN");
}

/// A6. Accounts without a password.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a6_account_without_a_password() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	let mut user = register(&sign_in, "external").await;
	let users = sign_in.identity_manager();
	users.remove_password(&mut user).await.unwrap();
	let s = session(&sign_in, &user).await;
	let direct = [
		two_factor.begin_enrollment(s.expose(), "", None).await.is_ok(),
		sign_in.change_email(s.expose(), "", "t@evil.example").await.is_ok(),
		sign_in.generate_email_change_token(s.expose(), "", "t@evil.example").await.is_ok(),
		sign_in.change_password(s.expose(), "", "Thief3#Password").await.is_ok(),
		sign_in.confirm_password(s.expose(), "").await.is_ok(),
	];
	println!("RESULT [{}] A6 library methods accepted without a password: {direct:?}", name());
	assert!(direct.iter().all(|ok| !ok), "BROKEN");
	// A route "set a password" of the host, with the check that the README names for sensitive things.
	let mut found = sign_in.find_recently_authenticated_user(s.expose()).await.unwrap();
	let added = users.add_password(&mut found, "Thief3#Password").await.is_ok();
	let thief = sign_in.authenticate("external", "Thief3#Password", true).await.unwrap();
	let mut enrolled = false;
	if let Some(user) = &thief.user {
		let s = session(&sign_in, user).await;
		let e = two_factor.begin_enrollment(s.expose(), "Thief3#Password", None).await.unwrap();
		enrolled = two_factor.confirm_enrollment(s.expose(), &totp(e.secret.expose())).await.is_ok();
	}
	println!("RESULT [{}] A6 host route find_recently_authenticated_user + add_password: password_set={added} thief_signs_in={:?} thief_turns_two_factor_on={enrolled}", name(), thief.result);
	// Sessions as `create_session` starts them, which is what an external login gets, have no proof.
	let mut other = register(&sign_in, "external2").await;
	users.remove_password(&mut other).await.unwrap();
	let s = sign_in.create_session(&other).await.unwrap();
	let gate = sign_in.find_recently_authenticated_user(s.expose()).await.is_ok();
	println!("RESULT [{}] A6 same route, session from create_session (no recorded proof): gate_passes={gate}", name());
}

/// A7. Two-factor is on, and the thief has a fresh session but neither password nor device.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a7_pause_the_owners_authenticator() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	for (user_name, method) in [("alice", "disable"), ("bob", "regenerate_recovery_codes")] {
		let (user, secret, recovery, _) = with_two_factor(&sign_in, &two_factor, user_name).await;
		forget_step(&db.pool, &user).await;
		let stolen = sign_in_2fa(&sign_in, &two_factor, user_name, SecondFactor::Code(&totp(&secret))).await.unwrap();
		forget_step(&db.pool, &user).await;
		// Control: before the attack, the owner's code works.
		let control = sign_in_2fa(&sign_in, &two_factor, user_name, SecondFactor::Code(&totp(&secret))).await;
		forget_step(&db.pool, &user).await;
		let mut answers = Vec::new();
		for _ in 0..6 {
			let code = wrong_code(&secret);
			let r = if method == "disable" {
				two_factor.disable(stolen.expose(), SecondFactor::Code(&code)).await.map(drop)
			} else {
				two_factor.regenerate_recovery_codes(stolen.expose(), &code).await.map(drop)
			};
			answers.push(format!("{:?}", r.unwrap_err()));
		}
		let owner = sign_in_2fa(&sign_in, &two_factor, user_name, SecondFactor::Code(&totp(&secret))).await;
		let status = two_factor.status(&user.id).await.unwrap();
		let pause = status.paused_until.map(|end| end - now());
		let alive = sign_in.find_session_user(stolen.expose()).await.unwrap().is_some();
		let with_recovery = sign_in_2fa(&sign_in, &two_factor, user_name, SecondFactor::RecoveryCode(recovery[0].expose())).await;
		println!(
			"RESULT [{}] A7 {method}: control_before={} answers={answers:?} owner_with_right_code={:?} pause_secs={pause:?} stolen_session_still_works={alive} owner_with_recovery_code={}",
			name(), control.is_ok(), owner.as_ref().map(|_| "signed in").map_err(Clone::clone), with_recovery.is_ok()
		);
		// Later, when the pause is over but the proof is old.
		run(&db.pool, "UPDATE user_totp SET retry_after = 1").await;
		run(&db.pool, format!("UPDATE security_tokens SET authenticated_at = {}", now() - 901)).await;
		let again = two_factor.disable(stolen.expose(), SecondFactor::Code("000000")).await;
		println!("RESULT [{}] A7 {method}: second pause after 15 minutes from the same session: {:?}", name(), again.err());
	}
}

/// A8. The owner enrols in the session that the thief shares. The thief races the last step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_a8_thief_races_the_owners_enrollment() {
	let db = db!(migrated());
	let pool = wide_pool(&db, 12, "").await;
	let (sign_in, two_factor) = managers(&pool);
	let (mut owner_done, mut ended, mut foreign) = (0, 0, 0);
	let rounds = 60;
	for round in 0..rounds {
		let user = register(&sign_in, &format!("u{round}")).await;
		let s = session(&sign_in, &user).await;
		let e = two_factor.begin_enrollment(s.expose(), PASSWORD, None).await.unwrap();
		let secret = e.secret.expose().to_owned();
		let mut thief = JoinSet::new();
		for i in 0..4 {
			let (two_factor, s, bad) = (two_factor.clone(), s.clone(), wrong_code(&secret));
			thief.spawn(async move {
				if i % 2 == 0 {
					two_factor.confirm_enrollment(s.expose(), &bad).await.is_ok()
				} else {
					two_factor.begin_enrollment(s.expose(), "guess", None).await.is_ok()
				}
			});
		}
		let mine = two_factor.confirm_enrollment(s.expose(), &totp(&secret)).await;
		while let Some(r) = thief.join_next().await {
			foreign += usize::from(r.unwrap());
		}
		let on = reload(&sign_in, &user).await.two_factor_enabled;
		assert_eq!(on, mine.is_ok(), "state does not match the owner's answer");
		if mine.is_ok() {
			owner_done += 1;
			forget_step(&pool, &user).await;
			sign_in_2fa(&sign_in, &two_factor, &format!("u{round}"), SecondFactor::Code(&totp(&secret))).await.unwrap();
		} else {
			ended += 1;
		}
		assert!(sign_in.find_session_user(s.expose()).await.unwrap().is_none() || mine.is_err());
	}
	println!("RESULT [{}] A8 rounds={rounds} owner_enrolled={owner_done} session_ended_by_guesses={ended} thief_accepted={foreign}", name());
	assert_eq!(foreign, 0, "BROKEN");
	pool.close().await;
}

/// A9. The sweep again, for an account with two-factor on. The thief also saw the code of the sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn q1_a9_sweep_with_two_factor_on() {
	let db = db!(migrated());
	let (sign_in, two_factor) = managers(&db.pool);
	let (user, secret, recovery, _) = with_two_factor(&sign_in, &two_factor, "alice").await;
	forget_step(&db.pool, &user).await;
	let seen = totp(&secret);
	let stolen = sign_in_2fa(&sign_in, &two_factor, "alice", SecondFactor::Code(&seen)).await.unwrap();
	let used = recovery[0].expose();
	let fresh = sign_in_2fa(&sign_in, &two_factor, "alice", SecondFactor::RecoveryCode(used)).await.unwrap();
	let before = reload(&sign_in, &user).await;
	let mut accepted = Vec::new();
	for s in [&stolen, &fresh] {
		let s = s.expose();
		for factor in [SecondFactor::Code(&seen), SecondFactor::RecoveryCode(used), SecondFactor::RecoveryCode("")] {
			accepted.push(two_factor.disable(s, factor).await.is_ok());
		}
		accepted.push(two_factor.regenerate_recovery_codes(s, &seen).await.is_ok());
		accepted.push(two_factor.begin_enrollment(s, "guess", Some(SecondFactor::RecoveryCode(recovery[1].expose()))).await.is_ok());
		accepted.push(sign_in.change_password(s, "guess", "Thief3#Password").await.is_ok());
		accepted.push(sign_in.change_email(s, "guess", "t@evil.example").await.is_ok());
	}
	let left = two_factor.status(&user.id).await.unwrap().recovery_codes_left;
	println!("RESULT [{}] A9 two-factor on: calls={} accepted={} account_unchanged={} recovery_codes_left={left} (a wrong password must not use one up)", name(), accepted.len(), accepted.iter().filter(|ok| **ok).count(), reload(&sign_in, &user).await == before);
	assert!(accepted.iter().all(|ok| !ok), "BROKEN");
	two_factor.begin_enrollment(fresh.expose(), PASSWORD, Some(SecondFactor::RecoveryCode(recovery[1].expose()))).await.unwrap();
	two_factor.disable(fresh.expose(), SecondFactor::RecoveryCode(recovery[2].expose())).await.unwrap();
	println!("CONTROL [{}] A9: password and a real code are accepted", name());
}
