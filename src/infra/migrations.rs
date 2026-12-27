use std::path::Path;

use sqlx::{
	Connection, Pool, SqlStr,
	migrate::{Migrate, MigrateError, Migrator},
};

use crate::core::abstractions::public::Dialect;

/// Records which identity migrations ran, separately from the application's own history.
const HISTORY_TABLE: &str = "_sqlx_identity_migrations";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MigrationError {
	#[error("sqlx migration failed: {0}")]
	Sqlx(#[source] MigrateError),
	/// An earlier attempt stopped part-way and the backend could not undo it (`MySQL` only).
	#[error(
		"identity migration {version} is partially applied; either undo its changes and delete \
		 its row from `{HISTORY_TABLE}`, or complete them and set `success` to true in that row"
	)]
	PartiallyApplied { version: i64 },
	#[error("unsupported identity database backend: {0}")]
	UnsupportedBackend(String),
	#[error("failed to export identity migrations: {0}")]
	Export(#[from] std::io::Error),
}

impl From<MigrateError> for MigrationError {
	fn from(error: MigrateError) -> Self {
		match error {
			// SQLx's own message names the wrong table.
			MigrateError::Dirty(version) => Self::PartiallyApplied { version },
			error => Self::Sqlx(error),
		}
	}
}

impl From<sqlx::Error> for MigrationError {
	fn from(error: sqlx::Error) -> Self {
		Self::Sqlx(error.into())
	}
}

#[cfg(feature = "sqlite")]
static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("./migrations/sqlite");
#[cfg(feature = "postgres")]
static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("./migrations/postgres");
#[cfg(feature = "mysql")]
static MYSQL_MIGRATOR: Migrator = sqlx::migrate!("./migrations/mysql");

fn embedded<DB: Dialect>() -> Result<&'static Migrator, MigrationError> {
	match DB::NAME {
		#[cfg(feature = "sqlite")]
		"SQLite" => Ok(&SQLITE_MIGRATOR),
		#[cfg(feature = "postgres")]
		"PostgreSQL" => Ok(&POSTGRES_MIGRATOR),
		#[cfg(feature = "mysql")]
		"MySQL" => Ok(&MYSQL_MIGRATOR),
		other => Err(MigrationError::UnsupportedBackend(other.to_owned())),
	}
}

fn identity_migrator<DB: Dialect>() -> Result<Migrator, MigrationError> {
	let source = embedded::<DB>()?;
	Ok(Migrator {
		migrations: source.migrations.clone(),
		ignore_missing: true,
		locking: true,
		no_tx: source.no_tx,
		table_name: std::borrow::Cow::Borrowed(HISTORY_TABLE),
		create_schemas: source.create_schemas.clone(),
	})
}

/// Whether every migration is already recorded, unchanged. Only reads.
///
/// Safe without a lock: `SQLite` commits a migration together with its record, and records are
/// never removed, so a "yes" cannot become wrong. After a "no", or an error such as a missing
/// history table, the caller takes the lock and checks again.
async fn is_current<C: Migrate>(migrator: &Migrator, connection: &mut C) -> bool {
	let Ok(applied) = connection.list_applied_migrations(HISTORY_TABLE).await else {
		return false;
	};
	migrator.iter().all(|migration| {
		applied
			.iter()
			.any(|a| a.version == migration.version && a.checksum == migration.checksum)
	})
}

/// Applies the embedded identity migrations to the selected `SQLx` backend.
///
/// Several application instances may call this at the same time; one migrates while the others
/// wait. Use either this function or files from [`export_migrations`], not both: they keep
/// separate histories.
///
/// Stop instances running an older version of this crate first: they cannot read users locked
/// under the new schema, and a lockout they write during the upgrade can be lost on `MySQL`.
///
/// This trusts the history of migrations and does not look at the schema. It does not notice a unique
/// index or a foreign key that somebody has dropped since, and the rules that depend on it, such as
/// one user for each name, are then gone without an error.
///
/// Foreign keys must also be enforced on every connection, as they are by default. Do not turn off
/// `foreign_keys` (`SQLite`), `foreign_key_checks` (`MySQL`) or triggers (`session_replication_role` in
/// `PostgreSQL`): deleting a user would leave the roles and logins behind, for whoever gets the same
/// ID later.
///
/// On `SQLite` this takes the write lock only when a migration is pending, and then fails if
/// another connection holds it for longer than the `busy_timeout`.
///
/// # Errors
/// Returns an error for an unsupported backend or an `SQLx` migration failure. After
/// [`MigrationError::PartiallyApplied`] the database needs a manual repair.
pub async fn migrate<DB: Dialect>(pool: &Pool<DB>) -> Result<(), MigrationError>
where
	DB::Connection: Migrate,
{
	let migrator = identity_migrator::<DB>()?;
	let mut connection = pool.acquire().await?;
	if DB::NAME == "SQLite" {
		if is_current(&migrator, &mut *connection).await {
			return Ok(());
		}
		// SQLx has no migration lock for SQLite, so take the write lock before reading the
		// history. The connection must go back to the pool: an in-memory database lives in it.
		// An owned `SqlStr` rather than a `&str` keeps this future `Send`.
		let begin = SqlStr::from_static("BEGIN IMMEDIATE");
		let mut transaction = connection.begin_with(begin).await?;
		migrator.run_direct(None, &mut *transaction, false).await?;
		transaction.commit().await?;
	} else {
		// SQLx releases its lock only on success. Closing the connection releases it after an
		// error or a cancelled call too; otherwise every other instance would wait forever.
		connection.close_on_drop();
		migrator.run_direct(None, &mut *connection, false).await?;
	}
	Ok(())
}

/// Writes the selected backend's identity migration SQL into a directory, one file per migration.
///
/// This is for applications that run every migration through their own `SQLx` migrator. Do not
/// also call [`migrate`] on such a database.
///
/// # Errors
/// Returns an error for an unsupported backend or an I/O failure.
pub fn export_migrations<DB: Dialect>(directory: impl AsRef<Path>) -> Result<(), MigrationError> {
	let migrator = embedded::<DB>()?;
	let directory = directory.as_ref();
	std::fs::create_dir_all(directory)?;
	for migration in migrator.iter() {
		let description = migration.description.replace(' ', "_");
		let file = format!("{}_{description}.sql", migration.version);
		std::fs::write(directory.join(file), migration.sql.as_str())?;
	}
	Ok(())
}
