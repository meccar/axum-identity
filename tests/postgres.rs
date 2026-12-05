#![cfg(feature = "postgres")]

mod common;

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_migrations_are_idempotent() {
	if std::env::var("TEST_DATABASE_URL").is_err() {
		return;
	}
	let pool = sqlx::PgPool::connect(&std::env::var("TEST_DATABASE_URL").unwrap())
		.await
		.unwrap();
	common::migrate_twice(&pool).await;
}
