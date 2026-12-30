use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::{Role, RoleManager, TRoleManager};

use crate::backend::Db;
use crate::common::{db, migrated};

fn role(id: &str, name: &str) -> Role<String> {
	let mut role = Role::new(id.into(), name);
	role.normalized_name = Some(name.to_uppercase());
	role
}

#[tokio::test]
async fn manager_creates_finds_updates_and_deletes() {
	let db = db!(migrated());
	let roles = RoleManager::new(SqlRoleStore::<Db, String>::new(db.pool.clone()));
	let (mut admin, editor) = (role("1", "admin"), role("2", "editor"));
	roles.create(&admin).await.unwrap();
	roles.create(&editor).await.unwrap();
	assert_eq!(
		roles.find_by_name("admin").await.unwrap(),
		Some(admin.clone())
	);
	admin.name = Some("owner".into());
	roles.update(&admin).await.unwrap();
	let mut stored = admin.clone();
	stored.normalized_name = Some("OWNER".into());
	assert_eq!(roles.find_by_id(&admin.id).await.unwrap(), Some(stored));
	assert_eq!(roles.find_by_name("admin").await.unwrap(), None);
	assert!(roles.delete(&admin.id).await.unwrap());
	assert_eq!(roles.find_by_id(&admin.id).await.unwrap(), None);
	assert_eq!(roles.find_by_id(&editor.id).await.unwrap(), Some(editor));
}

/// It used to look like a success (IMP-1).
#[tokio::test]
async fn updating_a_role_that_is_gone_fails_and_brings_nothing_back() {
	let db = db!(migrated());
	let roles = RoleManager::new(SqlRoleStore::<Db, String>::new(db.pool.clone()));
	let (admin, editor) = (role("1", "admin"), role("2", "editor"));
	roles.create(&admin).await.unwrap();
	roles.create(&editor).await.unwrap();
	assert!(roles.delete(&admin.id).await.unwrap());
	for missing in [&admin, &role("3", "never")] {
		for error in [
			roles.update(missing).await.unwrap_err(),
			TRoleManager::update(&roles, missing).await.unwrap_err(),
		] {
			assert!(matches!(error, sqlx::Error::RowNotFound), "{error}");
		}
		assert_eq!(roles.find_by_id(&missing.id).await.unwrap(), None);
	}
	assert_eq!(roles.find_by_id(&editor.id).await.unwrap(), Some(editor));
}

#[tokio::test]
async fn normalized_name_is_unique() {
	let db = db!(migrated());
	let roles = SqlRoleStore::<Db, String>::new(db.pool.clone());
	roles.create(&role("1", "admin")).await.unwrap();
	let error = roles.create(&role("2", "admin")).await.unwrap_err();
	assert!(
		error.as_database_error().unwrap().is_unique_violation(),
		"{error}"
	);
}

#[tokio::test]
async fn pages_are_ordered_and_do_not_overlap() {
	let db = db!(migrated());
	let roles = SqlRoleStore::<Db, String>::new(db.pool.clone());
	for (id, name) in [("1", "c"), ("2", "a"), ("3", "e"), ("4", "b"), ("5", "d")] {
		roles.create(&role(id, name)).await.unwrap();
	}
	let page = async |number, descending| {
		let request = PageRequest::new(number, 2).order_by("name", descending);
		let page = roles.find_page(&request).await.unwrap();
		assert_eq!((page.total, page.total_pages()), (5, 3));
		page.items
			.into_iter()
			.map(|r| r.name.unwrap())
			.collect::<String>()
	};
	assert_eq!(page(1, false).await, "ab");
	assert_eq!(page(2, false).await, "cd");
	assert_eq!(page(3, false).await, "e");
	assert_eq!(page(4, false).await, "");
	assert_eq!(page(1, true).await, "ed");
}

#[tokio::test]
async fn equal_sort_values_fall_back_to_the_id() {
	let db = db!(migrated());
	let roles = SqlRoleStore::<Db, String>::new(db.pool.clone());
	for id in ["3", "1", "2"] {
		let mut role = role(id, id);
		role.name = Some("same".into());
		roles.create(&role).await.unwrap();
	}
	let request = PageRequest::new(1, 10).order_by("name", true);
	let page = roles.find_page(&request).await.unwrap();
	let ids: Vec<_> = page.items.iter().map(|r| r.id.as_str()).collect();
	assert_eq!(ids, ["1", "2", "3"]);
}

#[tokio::test]
async fn unknown_sort_columns_are_rejected() {
	let db = db!(migrated());
	let roles = SqlRoleStore::<Db, String>::new(db.pool.clone());
	let request = PageRequest::new(1, 10).order_by("name\"; DROP TABLE roles; --", false);
	let error = roles.find_page(&request).await.unwrap_err();
	assert!(matches!(error, sqlx::Error::ColumnNotFound(_)), "{error}");
}

/// They are not even normalized: a test next to `normalize_role_name` shows that.
#[tokio::test]
async fn a_role_name_of_megabytes_finds_nothing_and_cannot_be_stored() {
	let db = db!(migrated());
	let roles = RoleManager::new(SqlRoleStore::<Db, String>::new(db.pool.clone()));
	roles
		.create(&Role::<String>::create("admin"))
		.await
		.unwrap();
	let endless = "a\u{301}\u{316}".repeat(400_000);
	assert!(roles.find_by_name(&endless).await.unwrap().is_none());
	assert!(roles.create(&Role::create(&endless)).await.is_err());
	let padded = format!("admin{}", " ".repeat(4000));
	assert!(roles.find_by_name(&padded).await.unwrap().is_some());
}
