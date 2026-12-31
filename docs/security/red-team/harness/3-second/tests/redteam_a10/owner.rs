//! Part 3 with the library: the thief ends sessions while the owner signs in and sets a new password.
//! Real Argon2 settings, because the time of the hashes is what the race is about.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum_identity::*;
use sqlx::Database;

use crate::backend::Db;
use crate::common::{OTHER_PASSWORD, PASSWORD, Users, db, migrated};
use crate::races::{isolations, pool_for, unique, why};

type Real = SignInManager<String, Users>;

#[tokio::test(flavor = "multi_thread")]
async fn p3_the_owner_against_a_thief_who_ends_sessions() {
	let db = db!(migrated());
	let pool = pool_for(&db, isolations()[0], 20).await;
	let s: Real = SignInManager::new(UserAccountManager::new(Users::new(pool.clone())), Argon2PasswordHasher::default(), IdentityOptions::default());
	for (what, thief, pause, way) in [
		("CONTROL no thief", false, 0, 0), ("thief without a pause", true, 0, 0), ("thief every 20 ms", true, 20, 0), ("thief every 100 ms", true, 100, 0),
		("owner: revoke_sessions after the password, then a session", true, 0, 1),
		("owner: IdentityManager::change_password after authenticate, no session", true, 0, 2),
		("administrator: locks, unlocks, then the owner", true, 0, 3),
	] {
		let (mut through, mut ended, mut change) = (0, 0, Duration::ZERO);
		let n = 60;
		for _ in 0..n {
			let mut u = UserAccount::<String>::create(format!("u{}", unique()));
			s.identity_manager().create(&mut u, PASSWORD).await.unwrap();
			let start = || SessionStart::new([AuthMethod::Password]);
			let stolen = s.create_session_with(&u, start()).await.unwrap().expose().to_owned();
			let (stop, s2, st, id) = (Arc::new(AtomicBool::new(false)), s.clone(), stolen.clone(), u.id.clone());
			let stop2 = stop.clone();
			let t = tokio::spawn(async move {
				let mut n = 0;
				while thief && !stop2.load(Ordering::SeqCst) {
					let Ok(Some(me)) = s2.authenticate_session(&st).await else { break };
					let mine = me.session().unwrap().id().unwrap().to_owned();
					for x in s2.list_sessions(&id).await.unwrap() {
						if x.id() != Some(&mine) { n += u32::from(s2.revoke_session_by_id(&id, x.id().unwrap()).await.unwrap()); }
					}
					tokio::time::sleep(Duration::from_millis(pause)).await;
				}
				n
			});
			if way == 3 {
				let mut a = s.identity_manager().find_by_id(&u.id).await.unwrap().unwrap();
				s.identity_manager().set_lockout_end(&mut a, Some(i64::MAX)).await.unwrap();
				s.identity_manager().set_lockout_end(&mut a, None).await.unwrap();
			}
			let mut a = s.authenticate(u.user_name.as_deref().unwrap(), PASSWORD, true).await.unwrap().user.unwrap();
			let ok = if way == 2 {
				why(s.identity_manager().change_password(&mut a, PASSWORD, OTHER_PASSWORD).await).is_ok()
			} else {
				if way == 1 { s.revoke_sessions(&a.id).await.unwrap(); }
				let mine = s.create_session_with(&a, start()).await.unwrap();
				let from = Instant::now();
				let r = why(s.change_password(mine.expose(), PASSWORD, OTHER_PASSWORD).await);
				change += from.elapsed();
				r.is_ok()
			};
			through += u32::from(ok);
			stop.store(true, Ordering::SeqCst);
			ended += t.await.unwrap();
			if ok { assert!(s.authenticate_session(&stolen).await.unwrap().is_none()); }
		}
		println!("OWNER {} | {what} | owner got through {through} of {n} | sessions ended by the thief {ended} | change_password took {:?} on average", Db::NAME, change / n);
	}
	pool.close().await;
}
