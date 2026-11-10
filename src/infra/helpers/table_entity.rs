use sqlx::FromRow;
use sqlx::sqlite::SqliteRow;

pub trait TableEntity: for<'r> FromRow<'r, SqliteRow> + Send + Unpin {
    fn table_name() -> &'static str;
}
