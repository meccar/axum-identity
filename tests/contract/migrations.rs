use std::path::Path;
use std::time::Duration;

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::{
	MigrationError, RoleManager, SessionAuthenticator, export_migrations, migrate,
};
use sqlx::Pool;
use sqlx::migrate::Migrator;

use crate::backend::{self, Db};
use crate::common::{Users, db, migrated};

/// The schema as first released, before any later migration.
const FIRST_VERSION: i64 = 20_260_101_000_000;

async fn scalar(pool: &Pool<Db>, sql: &'static str) -> i64 {
	sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn run(pool: &Pool<Db>, sql: &'static str) {
	sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

/// `migrate` with a deadline, so that a lock left behind fails the test instead of hanging it. A
/// wait for such a lock never ends, so the deadline can be long enough for a busy server.
async fn migrate_soon(pool: &Pool<Db>) -> Result<(), MigrationError> {
	tokio::time::timeout(Duration::from_secs(60), migrate(pool))
		.await
		.expect("migrate() answers within 60 seconds")
}

#[tokio::test]
async fn migrating_again_does_nothing() {
	let db = db!(migrated());
	let applied = "SELECT COUNT(*) FROM _sqlx_identity_migrations";
	let before = scalar(&db.pool, applied).await;
	migrate(&db.pool).await.unwrap();
	assert!(before >= 1);
	assert_eq!(scalar(&db.pool, applied).await, before);
}

#[tokio::test]
async fn application_migrations_keep_their_own_history() {
	let db = db!(backend::empty());
	let dir = std::env::temp_dir().join(format!("axum-identity-app-{}", uuid::Uuid::new_v4()));
	std::fs::create_dir(&dir).unwrap();
	std::fs::write(
		dir.join("20300101000000_app.sql"),
		"CREATE TABLE app (id INTEGER)",
	)
	.unwrap();
	let app = Migrator::new(dir.as_path()).await.unwrap();
	std::fs::remove_dir_all(&dir).unwrap();
	app.run(&db.pool).await.unwrap();
	migrate(&db.pool).await.unwrap();
	app.run(&db.pool).await.unwrap();
	assert_eq!(
		scalar(&db.pool, "SELECT COUNT(*) FROM _sqlx_migrations").await,
		1
	);
}

#[tokio::test]
async fn simultaneous_instances_all_succeed() {
	for round in 0..6 {
		let db = db!(backend::empty());
		// Half the rounds install from scratch, half upgrade an existing database.
		if round % 2 == 1 {
			first_version(&db.pool).await;
		}
		let mut pools = Vec::new();
		for _ in 0..8 {
			pools.push(db.second_pool().await);
		}
		let start = std::sync::Arc::new(tokio::sync::Barrier::new(pools.len()));
		let tasks: Vec<_> = pools
			.into_iter()
			.map(|pool| {
				let start = start.clone();
				tokio::spawn(async move {
					start.wait().await;
					migrate(&pool).await
				})
			})
			.collect();
		for task in tasks {
			task.await.unwrap().unwrap();
		}
	}
}

/// Creates the schema conflict used below: the application already owns a `roles` table.
async fn fail_first_migration(pool: &Pool<Db>) {
	run(pool, "CREATE TABLE roles (id INTEGER)").await;
	let error = migrate(pool).await.unwrap_err();
	assert!(matches!(error, MigrationError::Sqlx(_)), "{error}");
	run(pool, "DROP TABLE roles").await;
}

/// `MySQL` cannot roll back `CREATE TABLE`, so an operator has to repair it first. The other
/// backends recover as soon as the cause is gone.
#[tokio::test]
async fn other_instances_recover_after_a_failure() {
	let db = db!(backend::empty());
	fail_first_migration(&db.pool).await;
	// The first pool stays open, as it would in a running application.
	let other = db.second_pool().await;
	if <Db as sqlx::Database>::NAME == "MySQL" {
		for pool in [&other, &db.pool] {
			let error = migrate_soon(pool).await.unwrap_err();
			assert!(
				matches!(
					error,
					MigrationError::PartiallyApplied {
						version: FIRST_VERSION
					}
				),
				"{error}"
			);
			assert!(
				error.to_string().contains("_sqlx_identity_migrations"),
				"{error}"
			);
		}
		// The documented repair.
		run(&db.pool, "DROP TABLE user_accounts").await;
		run(
			&db.pool,
			"DELETE FROM _sqlx_identity_migrations WHERE success = FALSE",
		)
		.await;
	}
	migrate_soon(&other).await.unwrap();
	migrate_soon(&db.pool).await.unwrap();
}

#[tokio::test]
async fn a_cancelled_migration_does_not_block_others() {
	let db = db!(backend::empty());
	for _ in 0..10 {
		let _ = tokio::time::timeout(Duration::from_millis(3), migrate(&db.pool)).await;
	}
	let result = migrate_soon(&db.second_pool().await).await;
	let partial = matches!(result, Err(MigrationError::PartiallyApplied { .. }));
	// Only MySQL can be left half-migrated; what matters here is that it answers.
	assert!(
		result.is_ok() || (partial && <Db as sqlx::Database>::NAME == "MySQL"),
		"{result:?}"
	);
}

#[tokio::test]
async fn exported_files_build_the_same_schema() {
	let db = db!(backend::empty());
	let dir = std::env::temp_dir().join(format!("axum-identity-out-{}", uuid::Uuid::new_v4()));
	export_migrations::<Db>(&dir).unwrap();
	let exported = Migrator::new(dir.as_path()).await.unwrap();
	std::fs::remove_dir_all(&dir).unwrap();
	let source = Migrator::new(source_directory().as_path()).await.unwrap();
	let list = |migrator: &Migrator| {
		let row =
			|m: &sqlx::migrate::Migration| (m.version, m.description.clone(), m.checksum.clone());
		migrator.iter().map(row).collect::<Vec<_>>()
	};
	assert_eq!(list(&exported), list(&source));
	exported.run(&db.pool).await.unwrap();
	let user = crate::common::full_user("alice");
	Users::new(db.pool.clone()).create(&user).await.unwrap();
}

/// Creates a database with only the first migration, as an existing deployment has it.
async fn first_version(pool: &Pool<Db>) {
	up_to(FIRST_VERSION, pool).await;
}

async fn up_to(version: i64, pool: &Pool<Db>) {
	let all = Migrator::new(source_directory().as_path()).await.unwrap();
	let first = all
		.iter()
		.filter(|m| m.version <= version)
		.cloned()
		.collect();
	let mut first = Migrator::with_migrations(first);
	first.dangerous_set_table_name("_sqlx_identity_migrations");
	first.run(pool).await.unwrap();
}

#[tokio::test]
async fn existing_lockouts_survive_the_upgrade() {
	// 2099-01-01T00:00:00Z
	const END: i64 = 4_070_908_800;
	let db = db!(backend::empty());
	first_version(&db.pool).await;
	let cases: &[(&str, Option<i64>)] = match <Db as sqlx::Database>::NAME {
		"PostgreSQL" => &[
			("NULL", None),
			("'2099-01-01 02:00:00.9+02'", Some(END)),
			("'1969-12-31 23:59:59.5+00'", Some(-1)),
			("'infinity'", Some(i64::MAX)),
			("'-infinity'", None),
		],
		"MySQL" => &[
			("NULL", None),
			("'2099-01-01 00:00:00.9'", Some(END)),
			("'1969-12-31 23:59:59.5'", Some(-1)),
		],
		_ => &[
			("NULL", None),
			("'4070908800'", Some(END)),
			("'+4070908800'", Some(END)),
			("'2099-01-01T00:00:00Z'", Some(END)),
			("'2099-01-01T02:00:00+02:00'", Some(END)),
			("''", None),
			("'garbage'", None),
		],
	};
	for (id, (value, _)) in cases.iter().enumerate() {
		let sql = format!(
			"INSERT INTO user_accounts (id, user_name, email_confirmed, phone_number_confirmed, \
			 two_factor_enabled, lockout_end, lockout_enabled, access_failed_count) \
			 VALUES ('{id}', 'kept', TRUE, FALSE, TRUE, {value}, TRUE, 3)"
		);
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
	}
	migrate(&db.pool).await.unwrap();
	let users = Users::new(db.pool.clone());
	for (id, (value, expected)) in cases.iter().enumerate() {
		let user = users.find_by_id(&id.to_string()).await.unwrap().unwrap();
		assert_eq!(user.lockout_end, *expected, "{value}");
		assert_eq!(
			(user.user_name.as_deref(), user.access_failed_count),
			(Some("kept"), 3)
		);
	}
}

/// `roles.normalized_name` was never filled in before (DB-5).
#[tokio::test]
async fn existing_roles_get_their_normalized_names() {
	let db = db!(backend::empty());
	first_version(&db.pool).await;
	run(
		&db.pool,
		"INSERT INTO user_accounts (id, user_name, email_confirmed, phone_number_confirmed, \
		 two_factor_enabled, lockout_enabled, access_failed_count) \
		 VALUES ('u', 'kept', TRUE, FALSE, TRUE, TRUE, 3)",
	)
	.await;
	run(
		&db.pool,
		"INSERT INTO roles (id, name, normalized_name) VALUES \
		 ('1', ' Admin\t', NULL), ('2', 'Editor', 'editor'), ('3', 'R\u{e9}dacteur', 'OWNER'), \
		 ('4', NULL, NULL), ('5', NULL, NULL), \
		 ('6', 'viewer', 'FINANCE'), ('7', 'root', NULL), ('8', 'finance', 'VIEWER')",
	)
	.await;
	run(
		&db.pool,
		"INSERT INTO user_roles (user_id, role_id) VALUES ('u', '1'), ('u', '3')",
	)
	.await;
	run(
		&db.pool,
		"INSERT INTO user_logins (login_provider, provider_key, provider_display_name, user_id) \
		 VALUES ('Idp', 'aBc', 'shown', 'u')",
	)
	.await;
	migrate(&db.pool).await.unwrap();
	let roles = RoleManager::<String, _>::new(SqlRoleStore::<Db, String>::new(db.pool.clone()));
	for (name, id) in [
		("admin", "1"),
		("EDITOR", "2"),
		("viewer", "6"),
		("root", "7"),
		("finance", "8"),
	] {
		let role = roles.find_by_name(name).await.unwrap().unwrap();
		assert_eq!(role.id, id);
	}
	// SQL cannot normalize this one everywhere, so saving it once is up to the application.
	let mut accented = roles.find_by_id(&"3".into()).await.unwrap().unwrap();
	assert_eq!(accented.normalized_name, None);
	roles.update(&accented).await.unwrap();
	accented.normalized_name = Some("R\u{c9}DACTEUR".into());
	assert_eq!(
		roles.find_by_name("r\u{e9}dacteur").await.unwrap(),
		Some(accented)
	);
	assert_eq!(
		scalar(&db.pool, "SELECT COUNT(*) FROM user_logins").await,
		1
	);
	// The foreign keys still work.
	assert!(roles.delete(&"1".into()).await.unwrap());
	assert_eq!(scalar(&db.pool, "SELECT COUNT(*) FROM user_roles").await, 1);
	Users::new(db.pool.clone())
		.delete(&"u".into())
		.await
		.unwrap();
	assert_eq!(
		scalar(&db.pool, "SELECT COUNT(*) FROM user_logins").await,
		0
	);
}

/// The last version whose sessions had no details.
const BEFORE_SESSION_DETAILS: i64 = 20_261_225_000_399;

#[tokio::test]
async fn sessions_and_reset_tokens_survive_the_upgrade_to_session_details() {
	let db = db!(backend::empty());
	up_to(BEFORE_SESSION_DETAILS, &db.pool).await;
	let mut alice = crate::common::full_user("alice");
	alice.two_factor_enabled = false;
	Users::new(db.pool.clone()).create(&alice).await.unwrap();
	// The stored hashes of a session token `abc` and a reset token `abc`.
	for (hash, purpose) in [
		(
			"cb61287a59987eb0d3b6357e5b48944abbdee296f4bf364b6fa78a6b5ee22e77",
			"session",
		),
		(
			"0464818a4e12bc1069a700844f5a36e49b9a3cee8b67c2231b9b2abf225485ab",
			"password-reset",
		),
	] {
		let sql = format!(
			"INSERT INTO security_tokens (token_hash, user_id, purpose, security_stamp, \
			 created_at, expires_at) VALUES ('{hash}', '{}', '{purpose}', 'security', 1, 9999999999)",
			alice.id
		);
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
	}
	migrate(&db.pool).await.unwrap();
	let mut options = axum_identity::IdentityOptions::default();
	options.token.session_idle_secs = 60;
	let sign_in = crate::common::sign_in_with(&db.pool, options);
	let user = sign_in.authenticate_session("abc").await.unwrap().unwrap();
	assert_eq!(user.id(), &alice.id);
	let session = user.session().unwrap();
	assert_eq!(
		(session.id(), session.authenticated_at(), session.methods()),
		(None, None, None)
	);
	assert_eq!(session.expires_at(), 9_999_999_999);
	// A new session next to it, and the reset token.
	let new = sign_in.create_session(&alice).await.unwrap();
	assert!(
		sign_in
			.find_session_user(new.expose())
			.await
			.unwrap()
			.is_some()
	);
	let users = sign_in.identity_manager();
	users
		.reset_password(&mut alice, "abc", crate::common::PASSWORD)
		.await
		.unwrap();
	assert!(sign_in.find_session_user("abc").await.unwrap().is_none());
}

/// Which of two such roles is meant is the operator's decision, so the upgrade has to stop.
#[tokio::test]
async fn roles_that_differ_only_in_case_stop_the_upgrade() {
	let db = db!(backend::empty());
	first_version(&db.pool).await;
	run(
		&db.pool,
		"INSERT INTO roles (id, name) VALUES ('1', 'Admin'), ('2', 'ADMIN')",
	)
	.await;
	let error = migrate_soon(&db.pool).await.unwrap_err();
	assert!(error.to_string().contains("normalized_name"), "{error}");
	let untouched = "SELECT COUNT(*) FROM roles WHERE normalized_name IS NULL";
	assert_eq!(scalar(&db.pool, untouched).await, 2);
	// The documented repair.
	run(
		&db.pool,
		"UPDATE roles SET name = 'Old admin' WHERE id = '2'",
	)
	.await;
	if <Db as sqlx::Database>::NAME == "MySQL" {
		run(
			&db.pool,
			"DELETE FROM _sqlx_identity_migrations WHERE success = FALSE",
		)
		.await;
	}
	migrate_soon(&db.pool).await.unwrap();
	assert_eq!(scalar(&db.pool, untouched).await, 0);
}

fn source_directory() -> std::path::PathBuf {
	let name = match <Db as sqlx::Database>::NAME {
		"PostgreSQL" => "postgres",
		"MySQL" => "mysql",
		_ => "sqlite",
	};
	Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("migrations")
		.join(name)
}

/// An application may use its pool, for example for its own migrations, before calling `migrate`.
#[tokio::test]
async fn connections_opened_before_an_upgrade_see_the_new_columns() {
	let db = db!(backend::empty());
	first_version(&db.pool).await;
	let mut early = db.pool.acquire().await.unwrap();
	sqlx::query("SELECT id FROM user_accounts")
		.fetch_all(&mut *early)
		.await
		.unwrap();
	migrate(&db.second_pool().await).await.unwrap();
	drop(early);
	let user = crate::common::full_user("alice");
	let users = Users::new(db.pool.clone());
	users.create(&user).await.unwrap();
	for _ in 0..2 {
		assert_eq!(
			users.find_by_id(&user.id).await.unwrap(),
			Some(user.clone())
		);
	}
}

/// The process died after a statement took effect but before that was recorded.
#[tokio::test]
async fn a_completed_but_unrecorded_mysql_migration_can_be_marked_done() {
	let db = db!(backend::empty());
	if <Db as sqlx::Database>::NAME != "MySQL" {
		return;
	}
	migrate(&db.pool).await.unwrap();
	let last = "SELECT MAX(version) FROM _sqlx_identity_migrations";
	let last = scalar(&db.pool, last).await;
	let mark = async |success: bool| {
		let sql = format!(
			"UPDATE _sqlx_identity_migrations SET success = {success} WHERE version = {last}"
		);
		sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
			.execute(&db.pool)
			.await
			.unwrap();
	};
	mark(false).await;
	let error = migrate_soon(&db.pool).await.unwrap_err();
	assert!(
		matches!(error, MigrationError::PartiallyApplied { version } if version == last),
		"{error}"
	);
	mark(true).await;
	migrate_soon(&db.pool).await.unwrap();
}

/// `SQLite` would otherwise store the text, and every later read of that user would fail.
#[tokio::test]
async fn lockout_end_rejects_text() {
	let db = db!(migrated());
	let user = crate::common::full_user("alice");
	let users = Users::new(db.pool.clone());
	users.create(&user).await.unwrap();
	let sql = "UPDATE user_accounts SET lockout_end = '2099-01-01T00:00:00Z'";
	assert!(sqlx::raw_sql(sql).execute(&db.pool).await.is_err());
	assert_eq!(users.find_by_id(&user.id).await.unwrap(), Some(user));
}
