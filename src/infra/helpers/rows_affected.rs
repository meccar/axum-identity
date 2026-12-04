#[cfg(feature = "sqlite")]
impl crate::core::abstractions::rows_affected::RowsAffected for sqlx::sqlite::SqliteQueryResult {
	fn rows_affected(&self) -> u64 {
		sqlx::sqlite::SqliteQueryResult::rows_affected(self)
	}
}

#[cfg(feature = "postgres")]
impl crate::core::abstractions::rows_affected::RowsAffected for sqlx::postgres::PgQueryResult {
	fn rows_affected(&self) -> u64 {
		sqlx::postgres::PgQueryResult::rows_affected(self)
	}
}

#[cfg(feature = "mysql")]
impl crate::core::abstractions::rows_affected::RowsAffected for sqlx::mysql::MySqlQueryResult {
	fn rows_affected(&self) -> u64 {
		sqlx::mysql::MySqlQueryResult::rows_affected(self)
	}
}
