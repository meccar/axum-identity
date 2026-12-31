//! Red-team proof of concept (second attack on RT-A10-1). Not part of the crate.
#![cfg(all(feature = "postgres", feature = "mfa", feature = "web"))]
#![allow(warnings, clippy::all, clippy::pedantic)]

mod common;
#[path = "redteam_a10/library.rs"]
mod library;
#[path = "redteam_a10/owner.rs"]
mod owner;
#[path = "redteam_a10/races.rs"]
mod races;

mod backend {
	use std::str::FromStr;

	use sqlx::postgres::{PgConnectOptions, PgConnection};
	use sqlx::{AssertSqlSafe, Connection};

	use crate::common::{TestDb, server_url};

	pub(crate) type Db = sqlx::Postgres;

	pub(crate) async fn empty() -> Option<TestDb> {
		let server = PgConnectOptions::from_str(&server_url("TEST_POSTGRES_URL")?)
			.expect("TEST_POSTGRES_URL");
		let name = format!("axum_identity_{}", uuid::Uuid::new_v4().simple());
		run(&server, format!("CREATE DATABASE {name}")).await;
		let options = server.clone().database(&name);
		let cleanup = move || {
			tokio::runtime::Runtime::new()
				.expect("start the cleanup runtime")
				.block_on(run(&server, format!("DROP DATABASE {name} WITH (FORCE)")));
		};
		Some(TestDb::new(options, cleanup).await)
	}

	async fn run(server: &PgConnectOptions, sql: String) {
		let mut connection = PgConnection::connect_with(server)
			.await
			.expect("connect to the server");
		sqlx::raw_sql(AssertSqlSafe(sql))
			.execute(&mut connection)
			.await
			.expect("manage the test database");
	}
}
