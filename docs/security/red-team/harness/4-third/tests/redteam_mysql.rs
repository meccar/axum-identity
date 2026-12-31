#![cfg(feature = "mysql")]
//! Item-8 library claims on mysql. Run under scripts/with-databases.sh.
use std::str::FromStr;
use sqlx::Connection;

type DB = sqlx::MySql;
const BACKEND: &str = "mysql";

async fn server() -> String { std::env::var("TEST_MYSQL_URL").expect("TEST_MYSQL_URL") }

async fn connect() -> sqlx::Pool<DB> {
	let url = server().await;
	let server_opts = <<DB as sqlx::Database>::Connection as sqlx::Connection>::Options::from_str(&url).unwrap();
	let name = format!("rt_{}", uuid::Uuid::new_v4().simple());
	{
		let mut c = <DB as sqlx::Database>::Connection::connect_with(&server_opts).await.unwrap();
		sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut c).await.unwrap();
	}
	let db_opts = database(server_opts, &name);
	let pool = sqlx::Pool::<DB>::connect_with(db_opts).await.unwrap();
	axum_identity::migrate(&pool).await.unwrap();
	pool
}

fn database(o: sqlx::mysql::MySqlConnectOptions, name: &str) -> sqlx::mysql::MySqlConnectOptions { o.database(name) }

#[path = "redteam_db/claims.rs"]
mod claims;
use claims::*;

#[tokio::test(flavor = "multi_thread")] async fn c_reset_first_password() { reset_first_password().await; }
#[tokio::test(flavor = "multi_thread")] async fn c_recovery_survives() { recovery_codes_survive_new_password_and_revoke().await; }
#[tokio::test(flavor = "multi_thread")] async fn c_sigma() { sigma_one_letter().await; }
