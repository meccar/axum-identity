//! Red-team proofs of concept against cb627ea. Not for the repository.
#![cfg(all(feature = "postgres", feature = "web", feature = "mfa"))]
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
#[path = "rt/browser_postgres.rs"]
mod browser_app;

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
