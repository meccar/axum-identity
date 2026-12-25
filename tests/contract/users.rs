use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::user_account_store::UserAccountStore;
use axum_identity::infra::stores::{
	SqlUserClaimStore, SqlUserLoginStore, SqlUserRoleStore, SqlUserTokenStore,
	role_store::SqlRoleStore,
};
use axum_identity::{Role, UserAccount, UserClaim, UserLogin, UserRole, UserToken};

use crate::backend::Db;
use crate::common::{Users, db, full_user, migrated};

#[tokio::test]
async fn every_column_round_trips() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let full = full_user("alice");
	let empty = UserAccount::<String>::create("bob");
	users.create(&full).await.unwrap();
	users.create(&empty).await.unwrap();
	assert_eq!(users.find_by_id(&full.id).await.unwrap(), Some(full));
	assert_eq!(users.find_by_id(&empty.id).await.unwrap(), Some(empty));
	assert_eq!(users.find_by_id(&"missing".into()).await.unwrap(), None);
}

#[tokio::test]
async fn update_changes_only_the_target() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let (mut alice, bob) = (full_user("alice"), full_user("bob"));
	users.create(&alice).await.unwrap();
	users.create(&bob).await.unwrap();
	alice.user_name = Some("alicia".into());
	alice.phone_number = None;
	alice.access_failed_count = 9;
	users.update(&alice).await.unwrap();
	assert_eq!(users.find_by_id(&alice.id).await.unwrap(), Some(alice));
	assert_eq!(users.find_by_id(&bob.id).await.unwrap(), Some(bob));
}

#[tokio::test]
async fn delete_removes_only_the_target() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let (alice, bob) = (full_user("alice"), full_user("bob"));
	users.create(&alice).await.unwrap();
	users.create(&bob).await.unwrap();
	assert!(users.delete(&alice.id).await.unwrap());
	assert!(!users.delete(&alice.id).await.unwrap());
	assert_eq!(users.find_by_id(&alice.id).await.unwrap(), None);
	assert_eq!(users.find_by_id(&bob.id).await.unwrap(), Some(bob));
}

#[tokio::test]
async fn lookups_use_the_normalized_columns() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	// The display values deliberately differ from the normalized ones by more than case.
	let mut alice = full_user("alice");
	alice.user_name = Some("display".into());
	alice.email = Some("display@example.com".into());
	users.create(&alice).await.unwrap();
	users.create(&full_user("bob")).await.unwrap();
	let by_name = users.find_by_name("ALICE").await.unwrap();
	let by_email = users.find_by_email("ALICE@EXAMPLE.COM").await.unwrap();
	assert_eq!(by_name.as_ref(), Some(&alice));
	assert_eq!(by_email.as_ref(), Some(&alice));
	assert_eq!(users.find_by_name("DISPLAY").await.unwrap(), None);
	assert_eq!(
		users.find_by_email("DISPLAY@EXAMPLE.COM").await.unwrap(),
		None
	);
}

#[tokio::test]
async fn normalized_name_and_email_are_unique() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	users.create(&full_user("alice")).await.unwrap();
	let mut same_name = full_user("bob");
	same_name.normalized_user_name = Some("ALICE".into());
	let mut same_email = full_user("carol");
	same_email.normalized_email = Some("ALICE@EXAMPLE.COM".into());
	for duplicate in [same_name, same_email] {
		let error = users.create(&duplicate).await.unwrap_err();
		assert!(
			error.as_database_error().unwrap().is_unique_violation(),
			"{error}"
		);
		assert_eq!(users.find_by_id(&duplicate.id).await.unwrap(), None);
	}
}

#[tokio::test]
async fn deleting_a_user_removes_only_their_records() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let role = Role::<String>::create("admin");
	SqlRoleStore::<Db, String>::new(db.pool.clone())
		.create(&role)
		.await
		.unwrap();
	let claims = SqlUserClaimStore::<Db, String>::new(db.pool.clone());
	let logins = SqlUserLoginStore::<Db, String>::new(db.pool.clone());
	let roles = SqlUserRoleStore::<Db, String>::new(db.pool.clone());
	let tokens = SqlUserTokenStore::<Db, String>::new(db.pool.clone());
	let people = [full_user("alice"), full_user("bob")];
	for user in &people {
		users.create(user).await.unwrap();
		let id = &user.id;
		claims.create(&UserClaim::create(id.clone())).await.unwrap();
		logins
			.create(&UserLogin::new(
				"oidc".into(),
				id.clone(),
				"OIDC".into(),
				id.clone(),
			))
			.await
			.unwrap();
		roles
			.create(&UserRole::new(id.clone(), role.id.clone()))
			.await
			.unwrap();
		tokens
			.create(&UserToken::new(id.clone(), "app".into(), "t".into(), "v"))
			.await
			.unwrap();
	}
	assert!(users.delete(&people[0].id).await.unwrap());
	for table in ["user_claims", "user_logins", "user_roles", "user_tokens"] {
		let sql = sqlx::AssertSqlSafe(format!("SELECT user_id FROM {table}"));
		let owners: Vec<String> = sqlx::query_scalar(sql).fetch_all(&db.pool).await.unwrap();
		assert_eq!(owners, [people[1].id.clone()], "{table}");
	}
}
