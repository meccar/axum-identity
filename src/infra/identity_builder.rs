use sqlx::Pool;

use crate::core::abstractions::public::Dialect;
use crate::infra::migrations::MigrationError;

/// Applies and exports the migrations for a pool. It builds no managers: see `SignInManager`.
#[derive(Debug)]
pub struct IdentityBuilder<DB: sqlx::Database> {
	pool: Pool<DB>,
}

impl<DB: sqlx::Database> IdentityBuilder<DB> {
	#[must_use]
	pub fn new(pool: Pool<DB>) -> Self {
		Self { pool }
	}

	#[must_use]
	pub fn pool(&self) -> &Pool<DB> {
		&self.pool
	}
}

impl<DB: Dialect> IdentityBuilder<DB>
where
	DB::Connection: sqlx::migrate::Migrate,
{
	/// Applies embedded migrations to this builder's pool.
	///
	/// # Errors
	/// Returns an error for an unsupported backend or a migration failure.
	pub async fn migrate(&self) -> Result<(), MigrationError> {
		crate::infra::migrations::migrate(&self.pool).await
	}

	/// Exports migration SQL for this builder's backend.
	///
	/// # Errors
	/// Returns an error for an unsupported backend or an I/O failure.
	pub fn export_migrations(
		&self,
		directory: impl AsRef<std::path::Path>,
	) -> Result<(), MigrationError> {
		crate::infra::migrations::export_migrations::<DB>(directory)
	}
}
