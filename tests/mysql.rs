#![cfg(feature = "mysql")]

mod common;
mod contract;

mod backend {
	use std::str::FromStr;

	use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
	use sqlx::{AssertSqlSafe, Connection};

	use crate::common::{TestDb, server_url};

	pub(crate) type Db = sqlx::MySql;

	pub(crate) async fn empty() -> Option<TestDb> {
		let server =
			MySqlConnectOptions::from_str(&server_url("TEST_MYSQL_URL")?).expect("TEST_MYSQL_URL");
		let name = format!("axum_identity_{}", uuid::Uuid::new_v4().simple());
		run(&server, format!("CREATE DATABASE {name}")).await;
		let options = server.clone().database(&name);
		// After a failed test a connection can still hold a lock on the database, and it cannot be
		// closed while cleanup blocks the runtime. Rather leave the database than wait forever.
		let drop = format!("SET lock_wait_timeout = 10; DROP DATABASE {name}");
		let cleanup = move || {
			tokio::runtime::Runtime::new()
				.expect("start the cleanup runtime")
				.block_on(run(&server, drop));
		};
		Some(TestDb::new(options, cleanup).await)
	}

	async fn run(server: &MySqlConnectOptions, sql: String) {
		let mut connection = MySqlConnection::connect_with(server)
			.await
			.expect("connect to the server");
		sqlx::raw_sql(AssertSqlSafe(sql))
			.execute(&mut connection)
			.await
			.expect("manage the test database");
	}
}
