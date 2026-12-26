use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::{Role, RoleManager};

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
	assert_eq!(
		roles.find_by_id(&admin.id).await.unwrap(),
		Some(Role {
			normalized_name: Some("OWNER".into()),
			..admin.clone()
		})
	);
	assert_eq!(roles.find_by_name("admin").await.unwrap(), None);
	assert!(roles.delete(&admin.id).await.unwrap());
	assert_eq!(roles.find_by_id(&admin.id).await.unwrap(), None);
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
