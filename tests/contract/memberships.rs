//! Claims, external logins, role membership and tokens, through their managers.

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::{
	SqlUserClaimStore, SqlUserLoginStore, SqlUserRoleStore, SqlUserTokenStore,
	role_store::SqlRoleStore,
};
use axum_identity::{
	Role, TUserClaimManager, TUserLoginManager, TUserRoleManager, TUserTokenManager, UserClaim,
	UserClaimManager, UserLogin, UserLoginManager, UserRole, UserRoleManager, UserToken,
	UserTokenManager,
};

use crate::backend::Db;
use crate::common::{TestDb, Users, db, full_user, migrated};

/// Two users, so that every check can prove the other one is untouched.
async fn two_users(db: &TestDb) -> (String, String) {
	let users = Users::new(db.pool.clone());
	let (alice, bob) = (full_user("alice"), full_user("bob"));
	users.create(&alice).await.unwrap();
	users.create(&bob).await.unwrap();
	(alice.id, bob.id)
}

#[tokio::test]
async fn claims() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let claims =
		UserClaimManager::<String, _>::new(SqlUserClaimStore::<Db, String>::new(db.pool.clone()));
	let claim = |user: &String, value: &str| {
		let mut claim = UserClaim::create(user.clone());
		claim.claim_type = Some("scope".into());
		claim.claim_value = Some(value.into());
		claim
	};
	let (read, write, other) = (
		claim(&alice, "read"),
		claim(&alice, "write"),
		claim(&bob, "read"),
	);
	for claim in [&read, &write, &other] {
		claims.add_claim(claim).await.unwrap();
	}
	let found = claims.get_claims(&alice).await.unwrap();
	assert!(
		found.len() == 2 && found.contains(&read) && found.contains(&write),
		"{found:?}"
	);
	assert!(!claims.remove_claim(&bob, &read.id).await.unwrap());
	assert_eq!(claims.get_claims(&alice).await.unwrap().len(), 2);
	assert!(claims.remove_claim(&alice, &read.id).await.unwrap());
	assert!(!claims.remove_claim(&alice, &read.id).await.unwrap());
	assert_eq!(claims.get_claims(&alice).await.unwrap(), [write]);
	assert_eq!(claims.remove_claims(&alice).await.unwrap(), 1);
	assert_eq!(claims.get_claims(&alice).await.unwrap(), []);
	assert_eq!(claims.get_claims(&bob).await.unwrap(), [other]);
}

#[tokio::test]
async fn logins() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let logins =
		UserLoginManager::<String, _>::new(SqlUserLoginStore::<Db, String>::new(db.pool.clone()));
	let login = |provider: &str, key: &str, user: &String| {
		UserLogin::new(
			provider.into(),
			key.into(),
			provider.to_uppercase(),
			user.clone(),
		)
	};
	let first = login("github", "1", &alice);
	let same_key = login("google", "1", &bob);
	let same_provider = login("github", "2", &bob);
	for login in [&first, &same_key, &same_provider] {
		logins.add_login(login).await.unwrap();
	}
	assert!(logins.add_login(&login("github", "1", &bob)).await.is_err());
	assert_eq!(
		logins.find_by_login("github", "1").await.unwrap(),
		Some(first.clone())
	);
	assert_eq!(logins.find_by_login("google", "2").await.unwrap(), None);
	assert!(!logins.remove_login(&bob, "github", "1").await.unwrap());
	assert_eq!(logins.get_logins(&alice).await.unwrap(), [first]);
	assert!(logins.remove_login(&alice, "github", "1").await.unwrap());
	assert!(!logins.remove_login(&alice, "github", "1").await.unwrap());
	assert_eq!(logins.get_logins(&alice).await.unwrap(), []);
	assert_eq!(logins.get_logins(&bob).await.unwrap().len(), 2);
}

#[tokio::test]
async fn role_membership() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let roles = SqlRoleStore::<Db, String>::new(db.pool.clone());
	for id in ["admin", "editor"] {
		roles.create(&Role::new(id.into(), id)).await.unwrap();
	}
	let members =
		UserRoleManager::<String, _>::new(SqlUserRoleStore::<Db, String>::new(db.pool.clone()));
	let member = |user: &String, role: &str| UserRole::new(user.clone(), role.to_owned());
	for (user, role) in [(&alice, "admin"), (&alice, "editor"), (&bob, "admin")] {
		members.add_to_role(&member(user, role)).await.unwrap();
	}
	assert!(members.add_to_role(&member(&bob, "admin")).await.is_err());
	assert_eq!(members.get_roles_for_user(&alice).await.unwrap().len(), 2);
	assert_eq!(
		members
			.get_users_in_role(&"admin".into())
			.await
			.unwrap()
			.len(),
		2
	);
	assert!(
		members
			.remove_from_role(&alice, &"admin".into())
			.await
			.unwrap()
	);
	assert!(
		!members
			.remove_from_role(&alice, &"admin".into())
			.await
			.unwrap()
	);
	let left = members.get_roles_for_user(&alice).await.unwrap();
	assert_eq!(left, [member(&alice, "editor")]);
	let admins = members.get_users_in_role(&"admin".into()).await.unwrap();
	assert_eq!(admins, [member(&bob, "admin")]);
}

#[tokio::test]
async fn tokens() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let tokens =
		UserTokenManager::<String, _>::new(SqlUserTokenStore::<Db, String>::new(db.pool.clone()));
	let token = |user: &String, provider: &str, name: &str| {
		let value = format!("{provider}/{name}");
		UserToken::new(user.clone(), provider.into(), name.into(), value)
	};
	let first = token(&alice, "app", "a");
	for token in [
		&first,
		&token(&alice, "app", "b"),
		&token(&alice, "web", "a"),
		&token(&bob, "app", "a"),
	] {
		tokens.set_token(token).await.unwrap();
	}
	assert_eq!(
		tokens.get_token(&alice, "app", "a").await.unwrap(),
		Some(first)
	);
	assert_eq!(tokens.get_token(&alice, "web", "b").await.unwrap(), None);
	assert!(tokens.remove_token(&alice, "app", "a").await.unwrap());
	assert!(!tokens.remove_token(&alice, "app", "a").await.unwrap());
	assert_eq!(tokens.remove_tokens(&alice).await.unwrap(), 2);
	assert!(tokens.get_token(&bob, "app", "a").await.unwrap().is_some());
}
