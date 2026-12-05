use std::path::Path;

use sqlx::{
	Pool,
	migrate::{MigrateError, Migrator},
};

use crate::core::abstractions::public::Dialect;

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
	#[error("sqlx migration failed: {0}")]
	Sqlx(#[from] MigrateError),
	#[error("unsupported identity database backend: {0}")]
	UnsupportedBackend(String),
	#[error("failed to export identity migrations: {0}")]
	Export(#[from] std::io::Error),
}

#[cfg(feature = "sqlite")]
static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("./migrations/sqlite");
#[cfg(feature = "postgres")]
static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("./migrations/postgres");
#[cfg(feature = "mysql")]
static MYSQL_MIGRATOR: Migrator = sqlx::migrate!("./migrations/mysql");

fn identity_migrator<DB: Dialect>() -> Result<Migrator, MigrationError> {
	let source: Option<&'static Migrator> = match DB::NAME {
		#[cfg(feature = "sqlite")]
		"SQLite" => Some(&SQLITE_MIGRATOR),
		#[cfg(feature = "postgres")]
		"PostgreSQL" => Some(&POSTGRES_MIGRATOR),
		#[cfg(feature = "mysql")]
		"MySQL" => Some(&MYSQL_MIGRATOR),
		_ => None,
	};

	let source = source.ok_or_else(|| MigrationError::UnsupportedBackend(DB::NAME.to_owned()))?;

	Ok(Migrator {
		migrations: source.migrations.clone(),
		ignore_missing: true,
		locking: true,
		no_tx: source.no_tx,
		table_name: std::borrow::Cow::Borrowed("_sqlx_identity_migrations"),
		create_schemas: source.create_schemas.clone(),
	})
}

/// Applies the embedded identity migrations to the selected `SQLx` backend.
///
/// # Errors
/// Returns an error for an unsupported backend or an `SQLx` migration failure.
pub async fn migrate<DB: Dialect>(pool: &Pool<DB>) -> Result<(), MigrationError>
where
	DB::Connection: sqlx::migrate::Migrate,
{
	identity_migrator::<DB>()?.run(pool).await?;
	Ok(())
}

/// Writes the selected backend's identity migration SQL into a directory.
///
/// # Errors
/// Returns an error for an unsupported backend or an I/O failure.
pub fn export_migrations<DB: Dialect>(directory: impl AsRef<Path>) -> Result<(), MigrationError> {
	let directory = directory.as_ref();
	std::fs::create_dir_all(directory)?;

	#[cfg(feature = "sqlite")]
	if DB::NAME == "SQLite" {
		std::fs::write(
			directory.join("20260101000000_create_identity_tables.sql"),
			include_str!("../../migrations/sqlite/20260101000000_create_identity_tables.sql"),
		)?;
		return Ok(());
	}

	#[cfg(feature = "postgres")]
	if DB::NAME == "PostgreSQL" {
		std::fs::write(
			directory.join("20260101000000_create_identity_tables.sql"),
			include_str!("../../migrations/postgres/20260101000000_create_identity_tables.sql"),
		)?;
		return Ok(());
	}

	#[cfg(feature = "mysql")]
	if DB::NAME == "MySQL" {
		std::fs::write(
			directory.join("20260101000000_create_identity_tables.sql"),
			include_str!("../../migrations/mysql/20260101000000_create_identity_tables.sql"),
		)?;
		return Ok(());
	}

	Err(MigrationError::UnsupportedBackend(DB::NAME.to_owned()))
}
