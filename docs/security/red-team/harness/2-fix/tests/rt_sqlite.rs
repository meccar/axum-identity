//! Red-team proofs of concept against cb627ea. Not for the repository.
#![cfg(all(feature = "sqlite", feature = "web", feature = "mfa"))]
#![allow(dead_code, clippy::all, clippy::pedantic)]
mod common;
#[path = "rt/kit.rs"]
mod kit;
#[path = "rt/q1.rs"]
mod q1;
#[path = "rt/q2.rs"]
mod q2;
#[path = "rt/q3.rs"]
mod q3;
#[path = "rt/browser_sqlite.rs"]
mod browser_app;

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
