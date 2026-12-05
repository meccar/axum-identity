#![cfg(feature = "mysql")]

mod common;

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_migrations_are_idempotent() {
	if std::env::var("TEST_DATABASE_URL").is_err() {
		return;
	}
	let pool = sqlx::MySqlPool::connect(&std::env::var("TEST_DATABASE_URL").unwrap())
		.await
		.unwrap();
	common::migrate_twice(&pool).await;
}
