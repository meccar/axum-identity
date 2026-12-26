#![cfg(feature = "sqlite")]

#[cfg(all(feature = "web", feature = "mfa"))]
#[path = "sqlite/browser_example.rs"]
mod browser_example;
mod common;
mod contract;
#[cfg(feature = "web")]
#[path = "sqlite/example.rs"]
mod example;

mod backend {
	use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};

	use crate::common::TestDb;

	pub(crate) type Db = sqlx::Sqlite;

	#[allow(clippy::unnecessary_wraps)] // same signature as the server backends
	pub(crate) async fn empty() -> Option<TestDb> {
		let dir = std::env::temp_dir().join(format!("axum-identity-{}", uuid::Uuid::new_v4()));
		std::fs::create_dir(&dir).expect("create the test directory");
		let options = SqliteConnectOptions::new()
			.filename(dir.join("identity.db"))
			.create_if_missing(true)
			.journal_mode(SqliteJournalMode::Wal)
			.synchronous(SqliteSynchronous::Off);
		let cleanup = move || std::fs::remove_dir_all(dir).expect("remove the test directory");
		Some(TestDb::new(options, cleanup).await)
	}
}

mod sqlite_only {
	use std::time::{Duration, Instant};

	use axum_identity::core::abstractions::repository::Repository;
	use axum_identity::{IdentityError, TIdentityManager, UserAccount};
	use sqlx::Connection;
	use sqlx::sqlite::SqlitePoolOptions;

	use crate::common::{OTHER_PASSWORD, PASSWORD, Users, db, full_user, migrated, sign_in};

	/// An in-memory database lives in its connection, so `migrate` must not close it.
	#[tokio::test]
	async fn migrating_keeps_an_in_memory_database() {
		let pool = SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.unwrap();
		axum_identity::migrate(&pool).await.unwrap();
		axum_identity::migrate(&pool).await.unwrap();
		let user = full_user("alice");
		let users = Users::new(pool);
		users.create(&user).await.unwrap();
		assert_eq!(users.find_by_id(&user.id).await.unwrap(), Some(user));
	}

	/// A wrong password writes to the database. Every other refusal has to try as well, or it is
	/// faster. Here a write shows, because it has to wait for the lock.
	#[tokio::test]
	async fn every_refusal_attempts_a_write() {
		let db = db!(migrated());
		let sign_in = sign_in(&db.pool);
		let users = sign_in.identity_manager();
		for name in ["alice", "locked"] {
			let mut user = UserAccount::<String>::create(name);
			users.create(&mut user, PASSWORD).await.unwrap();
			if name == "locked" {
				let forever = Some(i64::MAX);
				users.set_lockout_end(&mut user, forever).await.unwrap();
			}
		}
		for (name, password) in [
			("alice", "wrong"),
			("nobody", "wrong"),
			("locked", "wrong"),
			("locked", PASSWORD),
		] {
			for writes in [true, false] {
				let mut lock = db.pool.acquire().await.unwrap();
				sqlx::raw_sql("BEGIN IMMEDIATE")
					.execute(&mut *lock)
					.await
					.unwrap();
				let mut attempt = Box::pin(sign_in.authenticate(name, password, writes));
				let early = tokio::time::timeout(Duration::from_millis(500), &mut attempt).await;
				assert_eq!(early.is_err(), writes, "{name} {password}");
				sqlx::raw_sql("ROLLBACK").execute(&mut *lock).await.unwrap();
				if writes {
					attempt.await.unwrap();
				}
			}
		}
	}

	/// Not possible on `PostgreSQL` yet (DB-13), and unsafe on `MySQL` (DB-6).
	#[tokio::test]
	async fn upsert_by_email_keeps_the_existing_id() {
		let db = db!(migrated());
		let users = Users::new(db.pool.clone());
		let alice = full_user("alice");
		users.create(&alice).await.unwrap();
		let mut changed = full_user("alice");
		changed.password_hash = Some("new hash".into());
		assert_ne!(changed.id, alice.id);
		users
			.bulk_upsert(&[changed.clone()], &["normalized_email"])
			.await
			.unwrap();
		assert_eq!(users.find_by_id(&changed.id).await.unwrap(), None);
		changed.id = alice.id.clone();
		assert_eq!(users.find_by_id(&alice.id).await.unwrap(), Some(changed));
	}

	/// An application restart must not depend on other writers.
	#[tokio::test]
	async fn an_up_to_date_database_migrates_while_another_connection_writes() {
		let db = db!(migrated());
		let mut writer = db.pool.acquire().await.unwrap();
		let writing = writer.begin_with("BEGIN IMMEDIATE").await.unwrap();
		let start = Instant::now();
		axum_identity::migrate(&db.second_pool().await)
			.await
			.unwrap();
		// Waiting for the lock would take the full `busy_timeout` of 5 seconds, then fail.
		assert!(start.elapsed() < Duration::from_secs(2));
		drop(writing);
	}

	#[tokio::test]
	async fn a_pending_migration_waits_for_another_writer() {
		let db = db!(crate::backend::empty());
		let mut writer = db.pool.acquire().await.unwrap();
		let mut writing = writer.begin_with("BEGIN IMMEDIATE").await.unwrap();
		sqlx::query("CREATE TABLE app (id INTEGER)")
			.execute(&mut *writing)
			.await
			.unwrap();
		let pool = db.second_pool().await;
		let migrating = tokio::spawn(async move { axum_identity::migrate(&pool).await });
		tokio::time::sleep(Duration::from_millis(300)).await;
		assert!(!migrating.is_finished());
		writing.commit().await.unwrap();
		migrating.await.unwrap().unwrap();
		let users = Users::new(db.pool.clone());
		users.create(&full_user("alice")).await.unwrap();
	}

	/// The check without a lock must still notice a migration that changed after it ran.
	#[tokio::test]
	async fn a_changed_migration_is_still_reported() {
		let db = db!(migrated());
		sqlx::query("UPDATE _sqlx_identity_migrations SET checksum = x'00'")
			.execute(&db.pool)
			.await
			.unwrap();
		assert!(axum_identity::migrate(&db.pool).await.is_err());
	}

	/// Someone changes the password again between the reset and the read that follows it. Whoever
	/// did the reset must not get a session for that later password.
	#[tokio::test]
	async fn a_reset_does_not_return_a_later_password_change() {
		let db = db!(migrated());
		let sign_in = crate::common::sign_in(&db.pool);
		let users = sign_in.identity_manager();
		let mut alice = UserAccount::<String>::create("alice");
		users.create(&mut alice, PASSWORD).await.unwrap();
		let token = users.generate_password_reset_token(&alice).await.unwrap();
		sqlx::raw_sql(
			"CREATE TRIGGER later AFTER UPDATE OF password_hash ON user_accounts BEGIN \
			 UPDATE user_accounts SET security_stamp = 'later' WHERE id = NEW.id; END",
		)
		.execute(&db.pool)
		.await
		.unwrap();
		users
			.reset_password(&mut alice, token.expose(), OTHER_PASSWORD)
			.await
			.unwrap();
		let error = sign_in.create_session(&alice).await.unwrap_err();
		assert!(
			matches!(error, IdentityError::SecurityStampMismatch),
			"{error}"
		);
	}
}
