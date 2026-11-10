use sqlx::SqlitePool;

use crate::core::entities::User;
use crate::infra::stores::user_store::SqliteUserStore;
use crate::services::identity::UserManager;

#[tokio::test]
async fn sqlite_store_registers_and_verifies_a_user() {
    let pool = SqlitePool::connect("sqlite::memory:")
        .await
        .expect("database should connect");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL)",
    )
    .execute(&pool)
    .await
    .expect("table should be created");

    let store = SqliteUserStore::new(pool.clone());
    let manager: UserManager<sqlx::SqlitePool, User, SqliteUserStore> =
        UserManager::new(pool, store);
    let user = User::new("user@example.com");

    manager
        .create_async(&user, "P@ssw0rd!")
        .await
        .expect("user should be created");

    let found = manager
        .find_by_email_async("user@example.com")
        .await
        .expect("lookup should work");

    assert!(found.is_some());
    assert_eq!(found.as_ref().unwrap().email, "user@example.com");

    let password_hash = found
        .as_ref()
        .and_then(|user| user.password_hash.as_ref())
        .unwrap();
    let is_valid = manager
        .verify_password_async("P@ssw0rd!", password_hash)
        .await
        .expect("password check should work");

    assert!(is_valid);
}
