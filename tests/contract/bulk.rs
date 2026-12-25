use axum_identity::Role;
use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;

use crate::backend::Db;
use crate::common::{Users, db, full_user, migrated};

type Roles = SqlRoleStore<Db, String>;

/// More rows than fit in one statement on any backend (65,535 parameters, 4 per role).
const MANY: usize = 17_000;

fn many() -> Vec<Role<String>> {
	(0..MANY)
		.map(|i| Role::new(format!("{i:05}"), format!("role {i}")))
		.collect()
}

async fn count(roles: &Roles) -> u64 {
	roles
		.find_page(&PageRequest::new(1, 1))
		.await
		.unwrap()
		.total
}

#[tokio::test]
async fn batches_larger_than_one_statement_work() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	assert_eq!(roles.bulk_create(&many()).await.unwrap(), MANY as u64);
	assert_eq!(count(&roles).await, MANY as u64);
	let last = many().pop().unwrap();
	let found = roles.find_by_id(&last.id).await.unwrap().unwrap();
	assert_eq!(found.name, last.name);
	// Enough IDs to need several DELETE statements everywhere; only the first MANY exist.
	let ids: Vec<_> = (1..70_000).map(|i| format!("{i:05}")).collect();
	assert_eq!(roles.bulk_delete(&ids).await.unwrap(), MANY as u64 - 1);
	assert!(roles.find_by_id(&"00000".into()).await.unwrap().is_some());
}

#[tokio::test]
async fn a_failed_batch_changes_nothing() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	let mut batch = many();
	batch.last_mut().unwrap().id = "00000".into();
	assert!(roles.bulk_create(&batch).await.is_err());
	assert_eq!(count(&roles).await, 0);
}

#[tokio::test]
async fn bulk_update_changes_each_row() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	let mut batch = ["1", "2", "3"].map(|id| Role::<String>::new(id.into(), id));
	roles.bulk_create(&batch).await.unwrap();
	batch[0].name = Some("first".into());
	batch[1].name = Some("second".into());
	assert_eq!(roles.bulk_update(&batch[..2]).await.unwrap(), 2);
	for role in batch {
		assert_eq!(roles.find_by_id(&role.id).await.unwrap(), Some(role));
	}
}

#[tokio::test]
async fn upsert_by_id_replaces_every_other_column() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let (mut alice, bob, carol) = (full_user("alice"), full_user("bob"), full_user("carol"));
	users.create(&alice).await.unwrap();
	users.create(&bob).await.unwrap();
	let id = alice.id.clone();
	alice = full_user("alicia");
	alice.id = id;
	alice.password_hash = Some("new hash".into());
	alice.email_confirmed = false;
	alice.phone_number = None;
	users
		.bulk_upsert(&[alice.clone(), carol.clone()], &["id"])
		.await
		.unwrap();
	for user in [alice, bob, carol] {
		assert_eq!(users.find_by_id(&user.id).await.unwrap(), Some(user));
	}
}

#[tokio::test]
async fn empty_batches_do_nothing_and_bad_conflict_columns_fail() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	assert_eq!(roles.bulk_create(&[]).await.unwrap(), 0);
	assert_eq!(roles.bulk_update(&[]).await.unwrap(), 0);
	assert_eq!(roles.bulk_delete(&[]).await.unwrap(), 0);
	let role = [Role::<String>::create("admin")];
	assert!(roles.bulk_upsert(&role, &[]).await.is_err());
	assert!(roles.bulk_upsert(&role, &["nope"]).await.is_err());
	assert_eq!(count(&roles).await, 0);
}
