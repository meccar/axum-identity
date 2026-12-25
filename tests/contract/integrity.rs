//! Unique keys, composite keys and upserts (DB-3, DB-4, DB-5, DB-6, DB-8, DB-10, DB-13).

use std::sync::{Arc, Barrier};

use axum_identity::core::abstractions::PasswordVerificationResult;
use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::{Entity, Repository};
use axum_identity::core::abstractions::security::PasswordHasher;
use axum_identity::core::abstractions::sql_entity::SqlEntity;
use axum_identity::infra::stores::{
	SqlUserLoginStore, SqlUserRoleStore, SqlUserTokenStore, role_store::SqlRoleStore,
};
use axum_identity::{
	Argon2PasswordHasher, IdentityError, IdentityManager, IdentityOptions, Role, RoleManager,
	TIdentityManager, TUserLoginManager, TUserTokenManager, UserAccount, UserAccountManager,
	UserLogin, UserLoginKey, UserLoginManager, UserRole, UserRoleKey, UserToken, UserTokenKey,
	UserTokenManager,
};
use tokio::task::JoinSet;

use crate::backend::Db;
use crate::common::{PASSWORD, TestDb, Users, db, fast_hasher, full_user, migrated, sign_in};

type Logins = SqlUserLoginStore<Db, String>;
type Members = SqlUserRoleStore<Db, String>;
type Tokens = SqlUserTokenStore<Db, String>;
type Roles = SqlRoleStore<Db, String>;

async fn two_users(db: &TestDb) -> (UserAccount<String>, UserAccount<String>) {
	let users = Users::new(db.pool.clone());
	let (alice, bob) = (full_user("alice"), full_user("bob"));
	users.create(&alice).await.unwrap();
	users.create(&bob).await.unwrap();
	(alice, bob)
}

fn login(provider: &str, key: &str, user: &UserAccount<String>) -> UserLogin<String> {
	UserLogin::new(provider.into(), key.into(), "shown".into(), user.id.clone())
}

fn token(user: &UserAccount<String>, provider: &str, name: &str, value: &str) -> UserToken<String> {
	UserToken::new(user.id.clone(), provider.into(), name.into(), value)
}

fn assert_unique_violation(error: &sqlx::Error) {
	let database = error.as_database_error().expect("a database error");
	assert!(database.is_unique_violation(), "{error}");
}

/// Runs every generic operation on `rows`, of which each shares a part of its key with another.
/// `changed` is the first row with other values outside its key, if it has any there.
async fn check_repository<E, S>(store: &S, rows: [E; 4], changed: E)
where
	E: Entity + Clone + PartialEq + std::fmt::Debug + Send + Sync,
	E::Id: Send + Sync,
	S: Repository<E, Error = sqlx::Error>,
{
	let expect = async |rows: &[&E]| {
		let mut found = Vec::new();
		for page in 1..=3 {
			let page = store.find_page(&PageRequest::new(page, 2)).await.unwrap();
			assert_eq!(page.total, rows.len() as u64);
			found.extend(page.items);
		}
		assert_eq!(found.len(), rows.len());
		for row in rows {
			assert!(found.contains(row), "{row:?} is on one of the pages");
			assert!(store.exists(&row.id()).await.unwrap());
			assert_eq!(
				store.find_by_id(&row.id()).await.unwrap().as_ref(),
				Some(*row)
			);
		}
	};
	let [first, second, third, fourth] = &rows;
	assert!(!store.exists(&first.id()).await.unwrap());
	assert_eq!(store.find_by_id(&first.id()).await.unwrap(), None);
	store.create(first).await.unwrap();
	assert_unique_violation(&store.create(first).await.unwrap_err());
	assert_eq!(store.bulk_create(&rows[1..]).await.unwrap(), 3);
	expect(&[first, second, third, fourth]).await;

	store.update(&changed).await.unwrap();
	expect(&[&changed, second, third, fourth]).await;
	assert_eq!(store.bulk_update(&rows[..2]).await.unwrap(), 2);
	expect(&[first, second, third, fourth]).await;

	assert!(store.delete(&first.id()).await.unwrap());
	assert!(!store.delete(&first.id()).await.unwrap());
	expect(&[second, third, fourth]).await;
	assert_eq!(
		store.bulk_update(&rows[..2]).await.unwrap(),
		1,
		"one is gone"
	);
	let ids = [first.id(), second.id(), third.id()];
	assert_eq!(store.bulk_delete(&ids).await.unwrap(), 2);
	expect(&[fourth]).await;
}

#[tokio::test]
async fn role_memberships_support_every_generic_operation() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let roles = Roles::new(db.pool.clone());
	for id in ["admin", "editor"] {
		roles.create(&Role::new(id.into(), id)).await.unwrap();
	}
	let member =
		|user: &UserAccount<String>, role: &str| UserRole::new(user.id.clone(), role.into());
	let rows = [
		member(&alice, "admin"),
		member(&alice, "editor"),
		member(&bob, "admin"),
		member(&bob, "editor"),
	];
	let members = Members::new(db.pool.clone());
	check_repository(&members, rows.clone(), rows[0].clone()).await;
	// Every column is part of the key, so there is nothing to overwrite.
	let key = <UserRole<String> as SqlEntity<Db>>::KEY_COLUMNS;
	for _ in 0..2 {
		assert_eq!(members.bulk_upsert(&rows, key).await.unwrap(), 4);
	}
	let id = UserRoleKey {
		user_id: bob.id,
		role_id: "admin".into(),
	};
	assert_eq!(
		members.find_by_id(&id).await.unwrap(),
		Some(rows[2].clone())
	);
}

#[tokio::test]
async fn logins_support_every_generic_operation() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let rows = [
		login("github", "1", &alice),
		login("github", "2", &alice),
		login("google", "1", &bob),
		login("google", "2", &alice),
	];
	let mut changed = rows[0].clone();
	changed.provider_display_name = "changed".into();
	let logins = Logins::new(db.pool.clone());
	check_repository(&logins, rows.clone(), changed).await;
	let id = UserLoginKey {
		login_provider: "google".into(),
		provider_key: "2".into(),
	};
	assert_eq!(logins.find_by_id(&id).await.unwrap(), Some(rows[3].clone()));
}

#[tokio::test]
async fn tokens_support_every_generic_operation() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let rows = [
		token(&alice, "app", "a", "1"),
		token(&alice, "app", "b", "2"),
		token(&alice, "web", "a", "3"),
		token(&bob, "app", "a", "4"),
	];
	let mut changed = rows[0].clone();
	changed.value = None;
	let tokens = Tokens::new(db.pool.clone());
	check_repository(&tokens, rows.clone(), changed).await;
	let id = UserTokenKey {
		user_id: bob.id,
		login_provider: "app".into(),
		name: "a".into(),
	};
	assert_eq!(tokens.find_by_id(&id).await.unwrap(), Some(rows[3].clone()));
}

/// More keys than one statement names, each of two columns.
#[tokio::test]
async fn many_composite_keys_can_be_deleted_at_once() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let logins = Logins::new(db.pool.clone());
	let many: Vec<_> = (0..1203)
		.map(|i| login("idp", &i.to_string(), &alice))
		.collect();
	logins.bulk_create(&many).await.unwrap();
	let kept = login("other", "1", &bob);
	logins.create(&kept).await.unwrap();
	let ids: Vec<_> = many.iter().map(Entity::id).collect();
	assert_eq!(logins.bulk_delete(&ids).await.unwrap(), 1203);
	let page = logins.find_page(&PageRequest::new(1, 10)).await.unwrap();
	assert_eq!(page.items, [kept]);
}

#[tokio::test]
async fn setting_a_token_replaces_only_that_token() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let tokens = UserTokenManager::<String, _>::new(Tokens::new(db.pool.clone()));
	let others = [
		token(&bob, "app", "a", "bob"),
		token(&alice, "app", "b", "name"),
		token(&alice, "App", "a", "provider"),
		token(&alice, "app", "A", "case"),
	];
	for other in &others {
		tokens.set_token(other).await.unwrap();
	}
	let mut last = token(&alice, "app", "a", "first");
	for value in [Some("first"), Some("second"), Some("second"), None] {
		last.value = value.map(Into::into);
		tokens.set_token(&last).await.unwrap();
		let found = tokens.get_token(&alice.id, "app", "a").await.unwrap();
		assert_eq!(found, Some(last.clone()));
	}
	for other in others {
		let found = tokens
			.get_token(&other.user_id, &other.login_provider, &other.name)
			.await
			.unwrap();
		assert_eq!(found, Some(other));
	}
	assert!(tokens.remove_token(&alice.id, "app", "a").await.unwrap());
	assert_eq!(tokens.get_token(&alice.id, "app", "a").await.unwrap(), None);
}

#[tokio::test]
async fn a_token_needs_an_existing_owner() {
	let db = db!(migrated());
	let tokens = Tokens::new(db.pool.clone());
	let nobody = full_user("nobody");
	let error = UserTokenManager::<String, _>::new(tokens)
		.set_token(&token(&nobody, "app", "a", "secret-value"))
		.await
		.unwrap_err();
	let database = error.as_database_error().unwrap();
	assert!(database.is_foreign_key_violation(), "{error}");
	assert!(!format!("{error:?} {error}").contains("secret-value"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_token_replacements_leave_one_of_the_values() {
	let db = db!(migrated());
	let (alice, _) = two_users(&db).await;
	let tokens = UserTokenManager::<String, _>::new(Tokens::new(db.pool.clone()));
	for round in 0..5 {
		// The first writes of each round race to insert, the later ones to replace.
		let name = format!("round {round}");
		let mut tasks = JoinSet::new();
		for task in 0..8 {
			let (tokens, alice, name) = (tokens.clone(), alice.clone(), name.clone());
			tasks.spawn(async move {
				for write in 0..5 {
					let value = format!("{task}/{write}");
					tokens
						.set_token(&token(&alice, "app", &name, &value))
						.await?;
				}
				Ok::<_, sqlx::Error>(())
			});
		}
		for result in tasks.join_all().await {
			result.unwrap();
		}
		let found = tokens.get_token(&alice.id, "app", &name).await.unwrap();
		// Each task ends with its fifth write, so the last write of all is one of those.
		assert!(found.unwrap().value.unwrap().ends_with("/4"));
	}
	assert_eq!(tokens.remove_tokens(&alice.id).await.unwrap(), 5);
}

/// On `MySQL` these deadlock now and then. `set_token` has to cope with that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_tokens_survives_simultaneous_removals() {
	let db = db!(migrated());
	let (alice, _) = two_users(&db).await;
	// One pool has too few connections for deadlocks to be likely.
	let mut stores = Vec::new();
	for _ in 0..4 {
		let tokens = Tokens::new(db.second_pool().await);
		stores.push(UserTokenManager::<String, _>::new(tokens));
	}
	let mut removals = JoinSet::new();
	let mut writes = JoinSet::new();
	for task in 0..16 {
		let (tokens, alice) = (stores[task % 4].clone(), alice.clone());
		if task < 4 {
			removals.spawn(async move {
				loop {
					// A removal may lose a deadlock too, and is not what this test is about.
					let _ = tokens.remove_token(&alice.id, "app", "a").await;
				}
			});
		} else {
			writes.spawn(async move {
				for _ in 0..60 {
					tokens
						.set_token(&token(&alice, "app", "a", "value"))
						.await?;
				}
				Ok::<_, sqlx::Error>(())
			});
		}
	}
	let results = writes.join_all().await;
	removals.shutdown().await;
	for result in results {
		result.unwrap();
	}
}

/// `MySQL` has no conflict target and used to overwrite whatever user it found.
#[tokio::test]
async fn an_upsert_never_overwrites_a_row_found_through_another_key() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let users = Users::new(db.pool.clone());
	let carol = full_user("carol");
	let mut same_name = full_user("mallory");
	same_name.normalized_user_name = alice.normalized_user_name.clone();
	let mut same_email = full_user("mallory");
	same_email.normalized_email = alice.normalized_email.clone();
	let mut same_id = full_user("mallory");
	same_id.id = alice.id.clone();
	// Its own row exists, but it wants the name of another one.
	let mut renamed = bob.clone();
	renamed.normalized_user_name = alice.normalized_user_name.clone();
	let mut without_email = same_name.clone();
	without_email.normalized_email = None;
	for (user, by) in [
		(&same_name, "id"),
		(&same_email, "id"),
		(&renamed, "id"),
		(&same_name, "normalized_email"),
		(&without_email, "normalized_email"),
		(&renamed, "normalized_email"),
		(&same_id, "normalized_email"),
		(&same_email, "normalized_user_name"),
	] {
		let batch = [carol.clone(), user.clone()];
		let error = users.bulk_upsert(&batch, &[by]).await.unwrap_err();
		assert_unique_violation(&error);
		for user in [&alice, &bob] {
			let found = users.find_by_id(&user.id).await.unwrap();
			assert_eq!(found.as_ref(), Some(user), "by {by}");
		}
		assert!(!users.exists(&carol.id).await.unwrap(), "all or nothing");
	}
}

/// `MySQL` would accept these and overwrite whichever row it finds.
#[tokio::test]
async fn an_upsert_accepts_only_unique_keys() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let users = Users::new(db.pool.clone());
	let mut mallory = full_user("mallory");
	mallory.normalized_user_name = alice.normalized_user_name.clone();
	for by in [
		&["phone_number"][..],
		&["lockout_enabled"],
		&["id", "phone_number"],
		&["normalized_email", "normalized_user_name"],
	] {
		assert!(users.bulk_upsert(&[mallory.clone()], by).await.is_err());
		let found = users.find_by_id(&alice.id).await.unwrap();
		assert_eq!(found.as_ref(), Some(&alice), "by {by:?}");
	}
	let logins = Logins::new(db.pool.clone());
	let linked = login("idp", "1", &alice);
	logins.create(&linked).await.unwrap();
	for by in [&["login_provider"][..], &["provider_key"], &["user_id"]] {
		let stolen = login("idp", "1", &bob);
		assert!(logins.bulk_upsert(&[stolen], by).await.is_err());
		let found = logins.find_by_id(&linked.id()).await.unwrap();
		assert_eq!(found.as_ref(), Some(&linked));
	}
	// The order of the columns does not matter.
	let by = ["provider_key", "login_provider"];
	assert_eq!(
		logins
			.bulk_upsert(std::slice::from_ref(&linked), &by)
			.await
			.unwrap(),
		1
	);
}

/// Names that upper case or trimming could turn into the one a policy asks for, and roles whose
/// `normalized_name` was never set, so that the unique index did not check them.
#[tokio::test]
async fn a_lookalike_or_unchecked_role_grants_nothing() {
	use axum_identity::core::abstractions::authorization_store::AuthorizationStore;
	let db = db!(migrated());
	let (alice, _) = two_users(&db).await;
	let roles = RoleManager::new(Roles::new(db.pool.clone()));
	let store = Roles::new(db.pool.clone());
	let members = Members::new(db.pool.clone());
	let grant = async |role: &Role<String>| {
		let member = UserRole::new(alice.id.clone(), role.id.clone());
		members.create(&member).await.unwrap();
	};
	roles.create(&Role::create("admin")).await.unwrap();
	for name in ["adm\u{131}n", "admin\u{a0}", "\u{17f}upport"] {
		let role = Role::create(name);
		roles.create(&role).await.unwrap();
		grant(&role).await;
	}
	for normalized in [None, Some("OTHER")] {
		let mut role = Role::<String>::create("Admin");
		role.normalized_name = normalized.map(Into::into);
		store.create(&role).await.unwrap();
		grant(&role).await;
	}
	let names = Users::new(db.pool.clone())
		.find_role_names(&alice.id)
		.await
		.unwrap();
	assert_eq!(names.len(), 3, "{names:?}");
	let principal = axum_identity::Principal::new(&alice, names, Vec::new());
	for name in ["admin", "support"] {
		assert!(!principal.has_role(name), "{name}");
	}
	assert!(principal.has_role("ADM\u{131}N"));
}

#[tokio::test]
async fn an_upsert_can_use_each_unique_column() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let users = Users::new(db.pool.clone());
	for by in ["normalized_user_name", "normalized_email"] {
		let mut changed = alice.clone();
		changed.id = "ignored, the row keeps its own".into();
		changed.phone_number = Some(by.into());
		let new = full_user(by);
		let batch = [changed.clone(), new.clone()];
		assert_eq!(users.bulk_upsert(&batch, &[by]).await.unwrap(), 2);
		changed.id = alice.id.clone();
		for user in [&changed, &new, &bob] {
			let found = users.find_by_id(&user.id).await.unwrap();
			assert_eq!(found.as_ref(), Some(user), "by {by}");
		}
	}
	let roles = Roles::new(db.pool.clone());
	let mut admin = Role::<String>::create("admin");
	roles.create(&admin).await.unwrap();
	admin.name = Some("Admin".into());
	let batch = [Role {
		id: "ignored".into(),
		..admin.clone()
	}];
	let by = ["normalized_name"];
	assert_eq!(roles.bulk_upsert(&batch, &by).await.unwrap(), 1);
	assert_eq!(roles.find_by_id(&admin.id).await.unwrap(), Some(admin));
}

/// Holds every registration between the check for duplicates and the insert until all are there.
#[derive(Clone)]
struct MeetingHasher(Argon2PasswordHasher, Arc<Barrier>);

impl PasswordHasher for MeetingHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		tokio::task::block_in_place(|| self.1.wait());
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.0.verify_password(password, password_hash)
	}
}

type Registration = Result<UserAccount<String>, IdentityError<sqlx::Error>>;

/// Registers four users at the same time. None of them sees another one when it checks.
async fn register(
	db: &TestDb,
	options: IdentityOptions,
	users: [(&str, &str); 4],
) -> Vec<Registration> {
	let hasher = MeetingHasher(fast_hasher(), Arc::new(Barrier::new(users.len())));
	// All of them have to be in the hasher at once.
	let mut options = options;
	options.hashing.max_concurrent = users.len();
	let manager = UserAccountManager::new(Users::new(db.pool.clone()));
	let manager = IdentityManager::with_options(manager, hasher, options);
	let mut tasks = JoinSet::new();
	for (name, email) in users {
		let manager = manager.clone();
		let mut user = UserAccount::<String>::create(name);
		user.email = Some(email.into());
		tasks.spawn(async move {
			manager.create(&mut user, PASSWORD).await?;
			Ok(user)
		});
	}
	tasks.join_all().await
}

/// Exactly one registration wins, the others get `duplicate`, and the winner's row is its own.
async fn assert_one_winner(
	db: &TestDb,
	results: Vec<Registration>,
	duplicate: fn(&IdentityError<sqlx::Error>) -> bool,
) {
	let users = Users::new(db.pool.clone());
	let (won, lost): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
	assert_eq!(won.len(), 1);
	for error in lost {
		let error = error.unwrap_err();
		assert!(duplicate(&error), "{error:?}");
	}
	for winner in won {
		let winner = winner.unwrap();
		assert_eq!(
			users.find_by_id(&winner.id).await.unwrap(),
			Some(winner.clone())
		);
	}
	let page = users.find_page(&PageRequest::new(1, 10)).await.unwrap();
	assert_eq!(page.total, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn simultaneous_registrations_of_one_name_create_one_user() {
	let db = db!(migrated());
	let users = [
		("alice", "a@example.com"),
		("Alice", "b@example.com"),
		("ALICE", "c@example.com"),
		("alice", "d@example.com"),
	];
	let results = register(&db, IdentityOptions::default(), users).await;
	assert_one_winner(&db, results, |error| {
		matches!(error, IdentityError::DuplicateUserName)
	})
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn simultaneous_registrations_of_one_email_create_one_user() {
	let users = [
		("alice", "me@example.com"),
		("bob", "Me@example.com"),
		("carol", "me@Example.com"),
		("dave", "ME@EXAMPLE.COM"),
	];
	// The database keeps addresses unique whatever the option says, and never overwrites a user.
	for require_unique_email in [true, false] {
		let db = db!(migrated());
		let mut options = IdentityOptions::default();
		options.user.require_unique_email = require_unique_email;
		let results = register(&db, options, users).await;
		assert_one_winner(&db, results, |error| {
			matches!(error, IdentityError::DuplicateEmail)
		})
		.await;
	}
}

#[tokio::test]
async fn a_conflicting_change_reports_the_duplicate_and_keeps_both_users() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.user.require_unique_email = false;
	let sign_in = crate::common::sign_in_with(&db.pool, options);
	let manager = sign_in.identity_manager();
	let (alice, mut bob) = two_users(&db).await;
	let before = bob.clone();
	// `update` does not look for duplicates first, so these reach the unique index.
	bob.user_name = Some("ALICE".into());
	let error = manager.update(&mut bob).await.unwrap_err();
	assert!(
		matches!(error, IdentityError::DuplicateUserName),
		"{error:?}"
	);
	bob = before.clone();
	let taken = Some("Alice@example.com");
	let error = manager.set_email(&mut bob, taken).await.unwrap_err();
	assert!(matches!(error, IdentityError::DuplicateEmail), "{error:?}");
	assert_eq!(bob.concurrency_stamp, before.concurrency_stamp);
	let users = Users::new(db.pool.clone());
	for user in [alice, before] {
		assert_eq!(users.find_by_id(&user.id).await.unwrap(), Some(user));
	}
}

/// The unique index is not the only reason why an insert can fail.
#[tokio::test]
async fn other_failures_are_not_reported_as_duplicates() {
	let db = db!(migrated());
	let (alice, _) = two_users(&db).await;
	let mut carol = UserAccount::<String>::create("carol");
	carol.id = alice.id.clone();
	let sign_in = sign_in(&db.pool);
	let error = sign_in
		.identity_manager()
		.create(&mut carol, PASSWORD)
		.await
		.unwrap_err();
	let IdentityError::Store(error) = error else {
		panic!("{error:?}")
	};
	assert_unique_violation(&error);
}

/// Providers decide what their keys mean, so nothing but the same bytes is the same identity.
#[tokio::test]
async fn external_identities_match_exactly() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let logins = UserLoginManager::<String, _>::new(Logins::new(db.pool.clone()));
	let first = login("Idp", "aBc", &alice);
	logins.add_login(&first).await.unwrap();
	let similar = [
		("Idp", "abc"),
		("Idp", "ABC"),
		("Idp", "aBc "),
		("Idp", " aBc"),
		("Idp", "\u{e0}Bc"),
		("Idp", "a\u{300}Bc"),
		("Idp", "\u{ff41}Bc"),
		("Idp", "aBc\0"),
		("Idp", "aBc\u{200b}"),
		("idp", "aBc"),
		("Idp ", "aBc"),
	];
	for (provider, key) in similar {
		if key.contains('\0') && <Db as sqlx::Database>::NAME == "PostgreSQL" {
			// PostgreSQL cannot store it, so it must be refused and not cut off.
			assert!(logins.find_by_login(provider, key).await.is_err());
			continue;
		}
		let other = login(provider, key, &bob);
		assert_eq!(
			logins.find_by_login(provider, key).await.unwrap(),
			None,
			"{provider:?} {key:?}"
		);
		let removed = logins.remove_login(&alice.id, provider, key).await;
		assert!(!removed.unwrap());
		logins.add_login(&other).await.unwrap();
		assert_eq!(
			logins.find_by_login(provider, key).await.unwrap(),
			Some(other)
		);
	}
	assert_eq!(logins.get_logins(&alice.id).await.unwrap(), [first]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_external_identity_belongs_to_the_first_user_that_links_it() {
	let db = db!(migrated());
	let (alice, bob) = two_users(&db).await;
	let logins = UserLoginManager::<String, _>::new(Logins::new(db.pool.clone()));
	for round in 0..10 {
		let key = round.to_string();
		let mut tasks = JoinSet::new();
		for user in [&alice, &bob, &alice, &bob] {
			let (logins, login) = (logins.clone(), login("idp", &key, user));
			tasks.spawn(async move { logins.add_login(&login).await.map(|()| login) });
		}
		let (won, lost): (Vec<_>, Vec<_>) =
			tasks.join_all().await.into_iter().partition(Result::is_ok);
		assert_eq!((won.len(), lost.len()), (1, 3));
		for error in lost {
			assert_unique_violation(&error.unwrap_err());
		}
		let owner = logins.find_by_login("idp", &key).await.unwrap();
		assert_eq!(owner.as_ref(), won[0].as_ref().ok());
	}
}

#[tokio::test]
async fn role_names_are_unique_and_found_whatever_their_case() {
	let db = db!(migrated());
	let roles = RoleManager::new(Roles::new(db.pool.clone()));
	let mut admin = Role::<String>::create("Admin");
	// The manager does not rely on what the caller put there.
	admin.normalized_name = None;
	roles.create(&admin).await.unwrap();
	admin.normalized_name = Some("ADMIN".into());
	let editor = Role::<String>::create("R\u{e9}dacteur");
	roles.create(&editor).await.unwrap();
	for name in ["Admin", "admin", " ADMIN\t"] {
		assert_eq!(
			roles.find_by_name(name).await.unwrap().as_ref(),
			Some(&admin)
		);
	}
	for name in ["r\u{e9}dacteur", "Re\u{301}dacteur"] {
		assert_eq!(
			roles.find_by_name(name).await.unwrap().as_ref(),
			Some(&editor)
		);
	}
	for name in ["Admins", "Redacteur", ""] {
		assert_eq!(roles.find_by_name(name).await.unwrap(), None, "{name}");
	}
	for name in ["admin", " Admin ", "RE\u{301}DACTEUR"] {
		let mut role = Role::<String>::create(name);
		role.normalized_name = Some("something else".into());
		assert_unique_violation(&roles.create(&role).await.unwrap_err());
		role = editor.clone();
		role.name = Some(name.into());
		if name.trim().eq_ignore_ascii_case("admin") {
			assert_unique_violation(&roles.update(&role).await.unwrap_err());
		}
	}
	assert_eq!(roles.find_by_id(&admin.id).await.unwrap(), Some(admin));
	assert_eq!(roles.find_by_id(&editor.id).await.unwrap(), Some(editor));
}

/// Accents and characters that only look alike belong to different people.
#[tokio::test]
async fn users_with_similar_names_and_emails_are_different_users() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut jose = UserAccount::<String>::create("jose");
	jose.email = Some("jose@example.com".into());
	users.create(&mut jose, PASSWORD).await.unwrap();
	let accented = "jos\u{e9}@example.com";
	assert_eq!(users.find_by_email(accented).await.unwrap(), None);
	let mut other = UserAccount::<String>::create("other");
	other.email = Some(accented.into());
	users.create(&mut other, PASSWORD).await.unwrap();
	assert_eq!(users.find_by_email(accented).await.unwrap(), Some(other));
	let store = Users::new(db.pool.clone());
	for name in ["JOS\u{c9}", "jose", "JOSE "] {
		let found =
			axum_identity::core::abstractions::user_account_store::UserAccountStore::find_by_name(
				&store, name,
			)
			.await
			.unwrap();
		assert_eq!(found, None, "the store compares exactly: {name:?}");
	}
}
