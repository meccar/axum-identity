#![cfg(feature = "sqlite")]

mod common;

use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::BaseStore;
use axum_identity::{Role, UserAccount, UserClaim, UserLogin, UserRole, UserToken};
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};

async fn sqlite_pool() -> SqlitePool {
	SqlitePoolOptions::new()
		.max_connections(1)
		.connect("sqlite::memory:")
		.await
		.unwrap()
}

#[tokio::test]
async fn migrations_are_idempotent_and_identity_stores_round_trip() {
	let pool = sqlite_pool().await;
	common::migrate_twice(&pool).await;

	let user_store = BaseStore::<sqlx::Sqlite, UserAccount<String>>::new(pool.clone());
	let mut user = UserAccount::<String>::create("alice");
	user.normalized_user_name = Some("ALICE".into());
	user.email = Some("alice@example.com".into());
	user.normalized_email = Some("ALICE@EXAMPLE.COM".into());
	user.email_confirmed = true;
	user.password_hash = Some("hash".into());
	user.security_stamp = Some("stamp".into());
	user.concurrency_stamp = Some("concurrency".into());
	user.phone_number = Some("555-0100".into());
	user.phone_number_confirmed = true;
	user.two_factor_enabled = true;
	user.lockout_end = Some("2099-01-01T00:00:00Z".into());
	user.lockout_enabled = true;
	user.access_failed_count = 3;

	user_store.create(&user).await.unwrap();
	let found = user_store.find_by_id(&user.id).await.unwrap().unwrap();
	assert_eq!(found, user);

	let mut bulk_user = user.clone();
	bulk_user.id = "bulk-user".to_owned();
	bulk_user.normalized_user_name = Some("BULK-USER".into());
	bulk_user.normalized_email = Some("bulk@example.com".into());
	assert_eq!(user_store.bulk_create(&[bulk_user]).await.unwrap(), 1);

	let mut changed = user.clone();
	changed.user_name = Some("alice-updated".into());
	changed.normalized_email = Some("ALICE@EXAMPLE.COM".into());
	assert_eq!(
		user_store
			.bulk_upsert(&[changed], &["normalized_email"])
			.await
			.unwrap(),
		1
	);
	let page = user_store
		.find_page(&PageRequest::new(1, 10))
		.await
		.unwrap();
	assert_eq!(page.total, 2);

	let role_store = BaseStore::<sqlx::Sqlite, Role<String>>::new(pool.clone());
	let mut role = Role::<String>::create("admin");
	role.normalized_name = Some("ADMIN".into());
	role_store.create(&role).await.unwrap();
	assert_eq!(
		role_store.find_by_id(&role.id).await.unwrap(),
		Some(role.clone())
	);

	let claim_store = BaseStore::<sqlx::Sqlite, UserClaim<String>>::new(pool.clone());
	let mut claim = UserClaim::<String>::create(user.id.clone());
	claim.claim_type = Some("permission".into());
	claim.claim_value = Some("write".into());
	claim_store.create(&claim).await.unwrap();
	assert_eq!(
		claim_store.find_by_id(&claim.id).await.unwrap(),
		Some(claim.clone())
	);

	let login_store = BaseStore::<sqlx::Sqlite, UserLogin<String>>::new(pool.clone());
	let login = UserLogin::<String>::create(
		"oidc".into(),
		"subject".into(),
		"OIDC".into(),
		user.id.clone(),
	);
	login_store.create(&login).await.unwrap();
	assert_eq!(
		login_store
			.find_page(&PageRequest::new(1, 10))
			.await
			.unwrap()
			.total,
		1
	);

	let role_store_ref = BaseStore::<sqlx::Sqlite, UserRole<String>>::new(pool.clone());
	let user_role = UserRole::<String>::create(user.id.clone(), role.id.clone());
	role_store_ref.create(&user_role).await.unwrap();
	assert_eq!(
		role_store_ref
			.find_page(&PageRequest::new(1, 10))
			.await
			.unwrap()
			.total,
		1
	);

	let token_store = BaseStore::<sqlx::Sqlite, UserToken<String>>::new(pool.clone());
	let token = UserToken::<String>::create(user.id, "app".into(), "reset".into(), "token-value");
	token_store.create(&token).await.unwrap();
	assert_eq!(
		token_store
			.find_page(&PageRequest::new(1, 10))
			.await
			.unwrap()
			.total,
		1
	);
}

#[tokio::test]
async fn unrelated_migrator_does_not_break_identity_migration() {
	let pool = sqlite_pool().await;
	let dir = std::env::temp_dir().join("axum_identity_unrelated_migration");
	std::fs::create_dir_all(&dir).unwrap();
	std::fs::write(
		dir.join("20260201000000_create_unrelated_table.sql"),
		"CREATE TABLE unrelated_app_table (id INTEGER PRIMARY KEY);",
	)
	.unwrap();
	let unrelated = sqlx::migrate::Migrator::new(dir.as_path()).await.unwrap();
	unrelated.run(&pool).await.unwrap();
	common::migrate_twice(&pool).await;
}
