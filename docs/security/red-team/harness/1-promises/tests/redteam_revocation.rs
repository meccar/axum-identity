#![cfg(feature = "sqlite")]
//! Red-team A10: does revoke_sessions leave a survivor when a session is renewed concurrently?
//! Standalone (does not use the backend modules). Gated on env URLs; SQLite always runs.
#![allow(clippy::all, clippy::pedantic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::{
	AuthMethod, IdentityOptions, SessionStart, SignInManager, TIdentityManager, UserAccount,
	UserAccountManager,
};
use sqlx::{Pool, Row};

// A deliberately cheap hasher: the password hash is not what we attack here.
#[derive(Debug, Clone)]
struct PlainHasher;
impl PasswordHasher for PlainHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		Ok(format!("plain${password}"))
	}
	fn verify_password(
		&self,
		password: &str,
		hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		if hash == format!("plain${password}") {
			Ok(PasswordVerificationResult::Success)
		} else {
			Ok(PasswordVerificationResult::Failed)
		}
	}
}

const PW: &str = "correct horse battery staple";

/// One generic run over any sqlx backend whose store exists. Returns (rounds, survivors, overlaps,
/// revoke_errors, control_ok).
macro_rules! run_backend {
	($db:ty, $pool:expr, $label:expr, $rounds:expr) => {{
		let pool: Pool<$db> = $pool;
		axum_identity::migrate(&pool).await.unwrap();
		let store = SqlUserAccountStore::<$db, String>::new(pool.clone());
		let users = UserAccountManager::new(store);
		let mut opts = IdentityOptions::default();
		opts.token.session_idle_secs = 0;
		let sign_in = SignInManager::new(users, PlainHasher, opts);
		{
			let mut u = UserAccount::<String>::create("alice");
			u.email = Some("alice@example.com".into());
			sign_in.identity_manager().create(&mut u, PW).await.unwrap();
		}

		let attempt = sign_in.authenticate("alice", PW, true).await.unwrap();
		let user = attempt.user.expect("signed in");
		let user_id = user.id.clone();

		// ---- CONTROL A: a plain revoke with no competitor must leave nothing alive. ----
		let mut ctrl_tokens = Vec::new();
		for _ in 0..4 {
			let t = sign_in
				.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
				.await
				.unwrap();
			ctrl_tokens.push(t);
		}
		let revoked = sign_in.revoke_sessions(&user_id).await.unwrap();
		let mut control_ok = revoked >= 1;
		for t in &ctrl_tokens {
			if sign_in.find_session_user(t.expose()).await.unwrap().is_some() {
				control_ok = false; // a quiescent session survived revocation -> harness/impl broken
			}
		}
		// ---- CONTROL B: harness can see a survivor. A session made AFTER revoke must authenticate. ----
		let after = sign_in
			.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
			.await
			.unwrap();
		let harness_sees_survivor =
			sign_in.find_session_user(after.expose()).await.unwrap().is_some();
		sign_in.revoke_sessions(&user_id).await.unwrap();

		// ---- ATTACK: race revoke_sessions against confirm_password (which renews a session). ----
		let survivors = Arc::new(AtomicU64::new(0));
		let overlaps = Arc::new(AtomicU64::new(0));
		let revoke_errs = Arc::new(AtomicU64::new(0));
		for _round in 0..$rounds {
			// one victim session, freshly authenticated
			let token = sign_in
				.create_session_with(&user, SessionStart::new([AuthMethod::Password]))
				.await
				.unwrap();
			let si_a = sign_in.clone();
			let si_b = sign_in.clone();
			let uid = user_id.clone();
			let tok = token.expose().to_owned();
			let began = Arc::new(AtomicU64::new(0));
			let began_b = began.clone();
			// competitor: renew the session via confirm_password (needs the password: legitimate owner)
			let renew = tokio::spawn(async move {
				began_b.store(1, Ordering::SeqCst);
				si_b.confirm_password(&tok, PW).await
			});
			// revoker
			let rev = tokio::spawn(async move { si_a.revoke_sessions(&uid).await });
			let (new_tok, rev_res) = (renew.await.unwrap(), rev.await.unwrap());
			if began.load(Ordering::SeqCst) == 1 {
				overlaps.fetch_add(1, Ordering::SeqCst);
			}
			if rev_res.is_err() {
				revoke_errs.fetch_add(1, Ordering::SeqCst);
			}
			// Survivor test: after revoke returned, does any token for this session still authenticate?
			if let Ok(nt) = &new_tok {
				if sign_in.find_session_user(nt.expose()).await.unwrap().is_some() {
					survivors.fetch_add(1, Ordering::SeqCst);
				}
			}
			if sign_in.find_session_user(token.expose()).await.unwrap().is_some() {
				survivors.fetch_add(1, Ordering::SeqCst);
			}
			// clean up for next round
			sign_in.revoke_sessions(&user_id).await.unwrap();
		}
		let sqlite_ver: String = match sqlx::query("SELECT sqlite_version()")
			.fetch_optional(&pool)
			.await
		{
			Ok(Some(r)) => r.try_get::<String, _>(0).unwrap_or_default(),
			_ => String::new(),
		};
		println!(
			"[{}] rounds={} overlaps={} survivors={} revoke_errors={} control_quiescent_ok={} control_harness_sees_survivor={} sqlite_version={}",
			$label,
			$rounds,
			overlaps.load(Ordering::SeqCst),
			survivors.load(Ordering::SeqCst),
			revoke_errs.load(Ordering::SeqCst),
			control_ok,
			harness_sees_survivor,
			sqlite_ver,
		);
		assert!(control_ok, "CONTROL A failed: a quiescent session survived revoke");
		assert!(harness_sees_survivor, "CONTROL B failed: harness cannot detect a survivor");
		pool.close().await;
	}};
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_revocation_race() {
	let dir = std::env::temp_dir().join(format!("redteam_sqlite_{}.db", std::process::id()));
	let url = format!("sqlite://{}?mode=rwc", dir.display());
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.max_connections(8)
		.connect(&url)
		.await
		.unwrap();
	// WAL, as the README recommends for SQLite, to allow concurrent readers/writer.
	sqlx::query("PRAGMA journal_mode=WAL")
		.execute(&pool)
		.await
		.unwrap();
	sqlx::query("PRAGMA busy_timeout=5000")
		.execute(&pool)
		.await
		.unwrap();
	run_backend!(sqlx::Sqlite, pool, "sqlite-wal", 300);
	let _ = std::fs::remove_file(&dir);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_revocation_race() {
	let Ok(url) = std::env::var("TEST_POSTGRES_URL") else {
		eprintln!("NOT RUN: TEST_POSTGRES_URL unset");
		return;
	};
	for iso in ["repeatable read", "read committed"] {
		let pool = sqlx::postgres::PgPoolOptions::new()
			.max_connections(8)
			.after_connect({
				let iso = iso.to_owned();
				move |conn, _| {
					let iso = iso.clone();
					Box::pin(async move {
						sqlx::query(sqlx::AssertSqlSafe(format!(
							"SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL {iso}"
						)))
						.execute(conn)
						.await?;
						Ok(())
					})
				}
			})
			.connect(&url)
			.await
			.unwrap();
		// fresh schema
		sqlx::query("DROP SCHEMA public CASCADE")
			.execute(&pool)
			.await
			.unwrap();
		sqlx::query("CREATE SCHEMA public")
			.execute(&pool)
			.await
			.unwrap();
		run_backend!(sqlx::Postgres, pool, &format!("postgres-{iso}"), 200);
	}
}

#[cfg(feature = "mysql")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_revocation_race() {
	let Ok(url) = std::env::var("TEST_MYSQL_URL") else {
		eprintln!("NOT RUN: TEST_MYSQL_URL unset");
		return;
	};
	for iso in ["REPEATABLE READ", "READ COMMITTED"] {
		let pool = sqlx::mysql::MySqlPoolOptions::new()
			.max_connections(8)
			.after_connect({
				let iso = iso.to_owned();
				move |conn, _| {
					let iso = iso.clone();
					Box::pin(async move {
						sqlx::query(sqlx::AssertSqlSafe(format!(
							"SET SESSION TRANSACTION ISOLATION LEVEL {iso}"
						)))
						.execute(conn)
						.await?;
						Ok(())
					})
				}
			})
			.connect(&url)
			.await
			.unwrap();
		sqlx::query("SET FOREIGN_KEY_CHECKS=0")
			.execute(&pool)
			.await
			.unwrap();
		for tbl in [
			"user_recovery_codes",
			"user_totp",
			"security_tokens",
			"user_claims",
			"user_logins",
			"user_roles",
			"user_tokens",
			"roles",
			"user_accounts",
			"_sqlx_identity_migrations",
		] {
			let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE IF EXISTS {tbl}")))
				.execute(&pool)
				.await;
		}
		sqlx::query("SET FOREIGN_KEY_CHECKS=1")
			.execute(&pool)
			.await
			.unwrap();
		run_backend!(sqlx::MySql, pool, &format!("mysql-{iso}"), 200);
	}
}
