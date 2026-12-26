//! What one database refuses, all of them refuse (DB-16), IDs match exactly (DB-17), and an ID type
//! of the host works everywhere if it is stored as text (DB-7).

use std::fmt;

use crate::backend::Db;
use crate::common::{PASSWORD, UserId, Users, db, fast_hasher, full_user, migrated, sign_in};
use axum_identity::core::abstractions::repository::{Entity, Repository};
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
use axum_identity::infra::stores::{
	SqlUserClaimStore, SqlUserLoginStore, SqlUserRoleStore, SqlUserTokenStore,
};
use axum_identity::{
	IdentityError, IdentityOptions, Role, SessionAuthenticator, SignInManager, SignInResult,
	TIdentityManager, UserAccount, UserAccountManager, UserClaim, UserLogin, UserRole, UserRoleKey,
	UserToken,
};

type Claims = SqlUserClaimStore<Db, String>;
type Logins = SqlUserLoginStore<Db, String>;
type Members = SqlUserRoleStore<Db, String>;
type Roles = SqlRoleStore<Db, String>;
type Tokens = SqlUserTokenStore<Db, String>;

fn is_refused<T: fmt::Debug>(result: &Result<T, sqlx::Error>) -> bool {
	matches!(result, Err(sqlx::Error::InvalidArgument(_)))
}

/// Saves `fits` and reads it back, and checks that nothing saves `too_long`, which has another key.
async fn check_limit<E, S>(store: &S, fits: E, too_long: E, column: &str)
where
	E: Entity + Clone + PartialEq + fmt::Debug,
	S: Repository<E, Error = sqlx::Error>,
{
	store.create(&fits).await.unwrap();
	let found = store.find_by_id(&fits.id()).await.unwrap();
	assert!(found.as_ref() == Some(&fits), "{column}");
	let batch = [too_long.clone()];
	assert!(is_refused(&store.create(&too_long).await), "{column}");
	assert!(is_refused(&store.update(&too_long).await), "{column}");
	assert!(is_refused(&store.bulk_create(&batch).await), "{column}");
	assert!(is_refused(&store.bulk_update(&batch).await), "{column}");
	assert!(store.delete(&fits.id()).await.unwrap());
}

type Set = fn(&mut UserAccount<String>, String);

/// `MySQL` has these limits. In its non-strict mode it cuts off the rest without an error, and two
/// login keys could become the same.
#[tokio::test]
async fn every_database_has_the_same_limits_for_text() {
	// Characters, not bytes.
	let text = |length: usize| "é".repeat(length);
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let alice = full_user("alice");
	users.create(&alice).await.unwrap();

	let set: [(&str, Set); 7] = [
		("user_name", |u, t| u.user_name = Some(t)),
		("normalized_user_name", |u, t| {
			u.normalized_user_name = Some(t);
		}),
		("email", |u, t| u.email = Some(t)),
		("normalized_email", |u, t| u.normalized_email = Some(t)),
		("security_stamp", |u, t| u.security_stamp = Some(t)),
		("concurrency_stamp", |u, t| u.concurrency_stamp = Some(t)),
		("phone_number", |u, t| u.phone_number = Some(t)),
	];
	for (column, set) in set {
		let (mut fits, mut too_long) = (full_user("bob"), full_user("bob"));
		set(&mut fits, text(256));
		set(&mut too_long, text(257));
		check_limit(&users, fits, too_long, column).await;
	}
	let (mut fits, mut too_long) = (full_user("bob"), full_user("bob"));
	(fits.id, too_long.id) = (text(36), text(37));
	check_limit(&users, fits, too_long, "id").await;
	let (mut fits, mut too_long) = (full_user("bob"), full_user("bob"));
	fits.password_hash = Some("x".repeat(65_535));
	too_long.password_hash = Some("x".repeat(65_536));
	check_limit(&users, fits, too_long, "password_hash").await;

	let roles = Roles::new(db.pool.clone());
	let role = |length| Role::<String>::create(text(length));
	check_limit(&roles, role(256), role(257), "name").await;

	let logins = Logins::new(db.pool.clone());
	let login = |provider, key, shown| {
		UserLogin::new(text(provider), text(key), text(shown), alice.id.clone())
	};
	let fits = login(128, 256, 256);
	for too_long in [login(129, 1, 1), login(1, 257, 1), login(1, 1, 257)] {
		check_limit(&logins, fits.clone(), too_long, "login").await;
	}

	let tokens = Tokens::new(db.pool.clone());
	let token = |provider, name, value| {
		UserToken::new(
			alice.id.clone(),
			text(provider),
			text(name),
			"x".repeat(value),
		)
	};
	let fits = token(128, 256, 65_535);
	for too_long in [token(129, 1, 1), token(1, 257, 1), token(1, 1, 65_536)] {
		check_limit(&tokens, fits.clone(), too_long, "token").await;
	}

	let claims = Claims::new(db.pool.clone());
	let claim = |kind, value| {
		let mut claim = UserClaim::create(alice.id.clone());
		claim.claim_type = Some(text(kind));
		claim.claim_value = Some("x".repeat(value));
		claim
	};
	let fits = claim(256, 65_535);
	for too_long in [claim(257, 1), claim(1, 65_536)] {
		check_limit(&claims, fits.clone(), too_long, "claim").await;
	}
}

/// `PostgreSQL` cannot store this character. The others can.
#[tokio::test]
async fn a_null_character_is_refused_and_belongs_to_nobody() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	assert!(is_refused(
		&roles.create(&Role::create("admin\0guest")).await
	));
	let sign_in = sign_in(&db.pool);
	let attempt = sign_in.authenticate("ali\0ce", PASSWORD, true).await;
	assert_eq!(attempt.unwrap().result, SignInResult::InvalidCredentials);
	let users = sign_in.identity_manager();
	assert!(
		users
			.find_by_email("ali\0ce@example.com")
			.await
			.unwrap()
			.is_none()
	);
	// An ID can come from a link, and that of a session from a form.
	let id = "a\0b".to_owned();
	assert!(users.find_by_id(&id).await.unwrap().is_none());
	let alice = full_user("alice");
	Users::new(db.pool.clone()).create(&alice).await.unwrap();
	let revoked = sign_in.revoke_session_by_id(&alice.id, "a\0b").await;
	assert!(!revoked.unwrap());
}

/// Normalizing it would keep a thread of the server busy, before any limit applies.
#[tokio::test]
async fn a_very_long_name_is_unknown_and_costs_little() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = UserAccount::<String>::create("alice");
	let users = sign_in.identity_manager();
	users.create(&mut alice, PASSWORD).await.unwrap();
	let padded = |spaces| format!("alice{}", " ".repeat(spaces));
	assert!(users.find_by_name(&padded(4000)).await.unwrap().is_some());
	assert!(users.find_by_name(&padded(5000)).await.unwrap().is_none());
	assert!(users.find_by_email(&padded(5000)).await.unwrap().is_none());
	let attempt = sign_in.authenticate(&padded(5000), PASSWORD, true).await;
	assert_eq!(attempt.unwrap().result, SignInResult::InvalidCredentials);
}

/// Upper case can be longer: two characters for this one.
#[tokio::test]
async fn names_that_do_not_fit_are_invalid_before_anything_is_stored() {
	const GROWS: &str = "\u{390}";
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.user.allowed_user_name_characters.push_str(GROWS);
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let sign_in = SignInManager::new(users, fast_hasher(), options);
	let users = sign_in.identity_manager();
	for (name, fits) in [
		("a".repeat(256), true),
		("a".repeat(257), false),
		(GROWS.repeat(128), true),
		(GROWS.repeat(129), false),
	] {
		let mut user = UserAccount::<String>::create(&name);
		let result = users.create(&mut user, PASSWORD).await;
		if fits {
			result.unwrap();
			assert!(users.find_by_name(&name).await.unwrap().is_some());
		} else {
			assert!(matches!(result, Err(IdentityError::InvalidUserName)));
			let error = users.set_user_name(&mut user, Some(&name)).await;
			assert!(matches!(error, Err(IdentityError::InvalidUserName)));
		}
	}
	let mut user = UserAccount::<String>::create("alice");
	users.create(&mut user, PASSWORD).await.unwrap();
	// 254 bytes, the most for an address.
	let address = format!("{}@a", GROWS.repeat(126));
	users.set_email(&mut user, Some(&address)).await.unwrap();
	let error = users
		.set_email(&mut user, Some(&format!("{address}b")))
		.await;
	assert!(matches!(error, Err(IdentityError::InvalidEmail)));
}

/// `PostgreSQL` refused these, but only within one statement. The others kept the last one.
#[tokio::test]
async fn an_upsert_with_the_same_key_twice_changes_nothing() {
	let db = db!(migrated());
	let roles = Roles::new(db.pool.clone());
	let admin = Role::<String>::create("admin");
	roles.create(&admin).await.unwrap();
	let mut changed = admin.clone();
	changed.concurrency_stamp = Some("first".into());
	let mut again = changed.clone();
	again.concurrency_stamp = Some("second".into());
	let mut renamed = Role::<String>::create("admin");
	renamed.name = Some("Admin".into());
	for (last, by) in [(again, "id"), (renamed, "normalized_name")] {
		// Next to each other, and in different statements.
		for others in [0, 40_000] {
			let mut batch = vec![changed.clone()];
			batch.extend((0..others).map(|i| Role::new(format!("{i}"), format!("role {i}"))));
			batch.push(last.clone());
			let result = roles.bulk_upsert(&batch, &[by]).await;
			assert!(is_refused(&result), "{by} {others}: {result:?}");
			let found = roles.find_by_id(&admin.id).await.unwrap();
			assert_eq!(found.as_ref(), Some(&admin));
			assert!(!roles.exists(&"0".to_owned()).await.unwrap());
		}
	}
	let alice = full_user("alice");
	Users::new(db.pool.clone()).create(&alice).await.unwrap();
	let tokens = Tokens::new(db.pool.clone());
	let token = |name: &str| UserToken::new(alice.id.clone(), "app".into(), name.into(), "value");
	let by = ["name", "user_id", "login_provider"];
	let result = tokens.bulk_upsert(&[token("a"), token("a")], &by).await;
	assert!(is_refused(&result));
	let result = tokens.bulk_upsert(&[token("a"), token("A")], &by).await;
	assert_eq!(result.unwrap(), 2);
	// Two users without an address do not collide.
	let mut nobody = [full_user("bob"), full_user("carol")];
	for user in &mut nobody {
		(user.email, user.normalized_email) = (None, None);
	}
	let users = Users::new(db.pool.clone());
	let result = users.bulk_upsert(&nobody, &["normalized_email"]).await;
	assert_eq!(result.unwrap(), 2);
}

/// 72 MB in all. `MySQL` accepts statements of up to 64 MB by default.
#[tokio::test]
async fn a_batch_may_be_larger_than_the_largest_statement() {
	const CLAIMS: usize = 1200;
	let db = db!(migrated());
	let alice = full_user("alice");
	Users::new(db.pool.clone()).create(&alice).await.unwrap();
	let claims: Vec<_> = (0..CLAIMS)
		.map(|_| {
			let mut claim = UserClaim::create(alice.id.clone());
			claim.claim_value = Some("x".repeat(60_000));
			claim
		})
		.collect();
	let store = Claims::new(db.pool.clone());
	let saved = store.bulk_create(&claims).await.unwrap();
	assert_eq!(saved, CLAIMS as u64);
	let last = store.find_by_id(&claims[CLAIMS - 1].id).await.unwrap();
	// Without `assert_eq!`, which would print 60 KB.
	assert!(last.is_some_and(|last| Some(&last) == claims.last()));
}

/// The default collation of `MySQL` ignores case and accents.
#[tokio::test]
async fn ids_match_exactly() {
	let db = db!(migrated());
	let users = Users::new(db.pool.clone());
	let ids = ["user", "USER", "üser"];
	let all = [(ids[0], "a"), (ids[1], "b"), (ids[2], "c")].map(|(id, name)| {
		let mut user = full_user(name);
		user.id = id.into();
		user
	});
	users.create(&all[0]).await.unwrap();
	for id in &ids[1..] {
		assert!(users.find_by_id(&(*id).into()).await.unwrap().is_none());
		assert!(!users.delete(&(*id).into()).await.unwrap());
	}
	// Used to replace the first user.
	users.bulk_upsert(&all[1..], &["id"]).await.unwrap();
	for user in &all {
		let found = users.find_by_id(&user.id).await.unwrap();
		assert_eq!(found.as_ref(), Some(user));
	}

	let roles = Roles::new(db.pool.clone());
	for (id, name) in [("role", "reader"), ("ROLE", "owner")] {
		roles.create(&Role::new(id.into(), name)).await.unwrap();
	}
	let members = Members::new(db.pool.clone());
	let member = |user: &str, role: &str| UserRole::new(user.into(), role.into());
	members.create(&member("user", "role")).await.unwrap();
	for (user, role) in [("USER", "role"), ("user", "ROLE")] {
		let key = UserRoleKey {
			user_id: user.into(),
			role_id: role.into(),
		};
		assert!(!members.exists(&key).await.unwrap(), "{user} {role}");
	}
	// The foreign keys are exact too.
	assert!(members.create(&member("User", "role")).await.is_err());
	assert!(members.create(&member("user", "Role")).await.is_err());

	// Rows of one user are not those of another, and go with their own user only.
	let (claims, logins) = (Claims::new(db.pool.clone()), Logins::new(db.pool.clone()));
	let tokens = Tokens::new(db.pool.clone());
	for id in ids {
		let user = || id.to_owned();
		let claim = UserClaim::new(format!("claim of {id}"), user());
		claims.create(&claim).await.unwrap();
		let login = UserLogin::new("idp".into(), id.into(), "shown".into(), user());
		logins.create(&login).await.unwrap();
		let token = UserToken::new(user(), "app".into(), "name".into(), id);
		tokens.create(&token).await.unwrap();
	}
	assert!(users.delete(&"USER".into()).await.unwrap());
	for table in ["user_claims", "user_logins", "user_tokens"] {
		let sql = format!("SELECT COUNT(*) FROM {table}");
		let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
			.fetch_one(&db.pool)
			.await
			.unwrap();
		assert_eq!(count, 2, "{table}");
	}
}

#[tokio::test]
async fn an_id_type_of_the_host_works_when_stored_as_text() {
	let db = db!(migrated());
	let users = SqlUserAccountStore::<Db, UserId>::new(db.pool.clone());
	let options = IdentityOptions::default();
	let sign_in = SignInManager::new(UserAccountManager::new(users), fast_hasher(), options);
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<UserId>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let role = Role::<UserId>::create("admin");
	let roles = SqlRoleStore::<Db, UserId>::new(db.pool.clone());
	roles.create(&role).await.unwrap();
	let members = SqlUserRoleStore::<Db, UserId>::new(db.pool.clone());
	let member = UserRole::new(alice.id.clone(), role.id.clone());
	members.create(&member).await.unwrap();

	let attempt = sign_in.authenticate("alice", PASSWORD, true).await.unwrap();
	assert_eq!(attempt.result, SignInResult::Success);
	let token = sign_in.create_session(&alice).await.unwrap();
	let token = token.expose();
	let session = sign_in.authenticate_session(token).await.unwrap().unwrap();
	assert_eq!(session.id(), &alice.id);
	assert!(session.has_role("admin"));
	assert!(users.delete(&alice).await.unwrap());
	assert!(sign_in.authenticate_session(token).await.unwrap().is_none());
	assert!(!members.exists(&member.id()).await.unwrap());
}
