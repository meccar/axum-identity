#![allow(dead_code)]

use axum_identity::core::abstractions::public::Dialect;
use sqlx::Pool;

pub(crate) async fn migrate_twice<DB: Dialect>(pool: &Pool<DB>)
where
	DB::Connection: sqlx::migrate::Migrate,
{
	axum_identity::migrate(pool).await.unwrap();
	axum_identity::migrate(pool).await.unwrap();
}
