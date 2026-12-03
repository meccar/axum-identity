use sqlx::SqlitePool;

use crate::core::entities::UserAccount;
use crate::infra::stores::SqliteUserAccountStore;
use crate::services::identity::UserAccountManager;

#[tokio::test]
async fn sqlite_store_registers_and_verifies_a_user_account() {
	let pool = SqlitePool::connect("sqlite::memory:")
		.await
		.expect("database should connect");

	sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_accounts (id TEXT PRIMARY KEY, user_name TEXT, normalized_user_name TEXT, email TEXT, normalized_email TEXT, email_confirmed INTEGER NOT NULL DEFAULT 0, password_hash TEXT, security_stamp TEXT, concurrency_stamp TEXT, phone_number TEXT, phone_number_confirmed INTEGER NOT NULL DEFAULT 0, two_factor_enabled INTEGER NOT NULL DEFAULT 0, lockout_end TEXT, lockout_enabled INTEGER NOT NULL DEFAULT 0, access_failed_count INTEGER NOT NULL DEFAULT 0)",
    )
    .execute(&pool)
    .await
    .expect("table should be created");

	let store = SqliteUserAccountStore::new(pool.clone());
	let manager: UserAccountManager<String, SqliteUserAccountStore> =
		UserAccountManager::new(store);
	let mut user = UserAccount::<String>::new("user-1".to_string(), "user@example.com");
	user.email = Some("user@example.com".to_string());
	user.password_hash = Some("hashed-password".to_string());

	manager.create(&user).await.expect("user should be created");

	let found = manager
		.find_by_email("user@example.com")
		.await
		.expect("lookup should work");

	assert!(found.is_some());
	assert_eq!(
		found.as_ref().unwrap().email.as_deref(),
		Some("user@example.com")
	);
	assert_eq!(
		found.as_ref().unwrap().password_hash.as_deref(),
		Some("hashed-password")
	);
}
