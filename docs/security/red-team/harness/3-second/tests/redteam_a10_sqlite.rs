//! Red-team proof of concept (second attack on RT-A10-1). Not part of the crate.
#![cfg(all(feature = "sqlite", feature = "mfa", feature = "web"))]
#![allow(warnings, clippy::all, clippy::pedantic)]

mod common;
#[path = "redteam_a10/library.rs"]
mod library;
#[path = "redteam_a10/owner.rs"]
mod owner;
#[path = "redteam_a10/races.rs"]
mod races;
#[path = "redteam_a10/http.rs"]
mod http;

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
