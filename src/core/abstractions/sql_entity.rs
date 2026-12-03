use sqlx::Database;

use crate::core::abstractions::repository::Entity;
use crate::infra::helpers::sql_entity::ColumnBinder;

pub trait SqlEntity<DB: Database>: Entity + Send + Sync + Unpin + 'static {
	const TABLE: &'static str;
	const ID_COLUMN: &'static str = "id";
	const COLUMNS: &'static [&'static str];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>);
}
