use sqlx::SqlitePool;

use crate::core::entities::Role;
use crate::infra::stores::SqliteRoleStore;
use crate::services::identity::RoleManager;

#[tokio::test]
async fn sqlite_role_store_creates_and_finds_roles() {
	let pool = SqlitePool::connect("sqlite::memory:")
		.await
		.expect("database should connect");

	sqlx::query(
        "CREATE TABLE IF NOT EXISTS roles (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, normalized_name TEXT, concurrency_stamp TEXT)",
    )
    .execute(&pool)
    .await
    .expect("roles table should be created");

	let store = SqliteRoleStore::new(pool.clone());
	let manager: RoleManager<String, SqliteRoleStore> = RoleManager::new(store);
	let role = Role::new("role-1".to_string(), "Admin");

	manager.create(&role).await.expect("role should be created");

	let found_by_name = manager
		.find_by_name("Admin")
		.await
		.expect("role lookup should work");
	let found_by_id = manager
		.find_by_id(&"role-1".to_string())
		.await
		.expect("role lookup by id should work");

	assert!(found_by_name.is_some());
	assert_eq!(
		found_by_name.as_ref().unwrap().name.as_deref(),
		Some("Admin")
	);
	assert!(found_by_id.is_some());
	assert_eq!(found_by_id.as_ref().unwrap().id, "role-1");
}
