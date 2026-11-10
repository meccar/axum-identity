use sqlx::SqlitePool;

use axum_identity::core::entities::User;
use axum_identity::infra::stores::user_store::SqliteUserStore;
use axum_identity::services::identity::UserManager;

#[tokio::main]
async fn main() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let store = SqliteUserStore::new(pool.clone());
    let manager: UserManager<sqlx::SqlitePool, User, SqliteUserStore> = UserManager::new(pool, store);
    let user = User::new("user@example.com");

    manager.create_async(&user, "P@ssw0rd!").await.unwrap();

    let found = manager.find_by_email_async("user@example.com").await.unwrap();
    println!("user found: {:?}", found.map(|u| u.email));
}