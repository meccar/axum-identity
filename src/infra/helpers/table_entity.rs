use sqlx::FromRow;

#[cfg(feature = "sqlite")]
pub trait TableEntity: for<'r> FromRow<'r, sqlx::sqlite::SqliteRow> + Send + Unpin {
	fn table_name() -> &'static str;
}
