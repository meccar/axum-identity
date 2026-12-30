use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::role_store::RoleStore;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, TextColumn, TextLimit};
use crate::core::entities::Role;
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;

impl<DB, TId> SqlEntity<DB> for Role<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
	for<'q> bool: Encode<'q, DB> + Type<DB>,
	for<'q> i32: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "roles";
	const UNIQUE_KEYS: &'static [&'static [&'static str]] = &[&["normalized_name"]];
	const COLUMNS: &'static [&'static str] =
		&["id", "name", "normalized_name", "concurrency_stamp"];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("id", self.id.clone())
			.bind("name", self.name.clone())
			.bind("normalized_name", self.normalized_name.clone())
			.bind("concurrency_stamp", self.concurrency_stamp.clone());
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			("id", Some(self.id.to_string().into()), TextLimit::ID),
			(
				"name",
				self.name.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"normalized_name",
				self.normalized_name.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"concurrency_stamp",
				self.concurrency_stamp.as_deref().map(Into::into),
				TextLimit::NAME,
			),
		]
	}
}

/// The SQL store for roles.
pub type SqlRoleStore<DB, TId> = BaseStore<DB, Role<TId>>;

impl<DB, TId> RoleStore<TId> for BaseStore<DB, Role<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Role<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn find_by_name(&self, name: &str) -> Result<Option<Role<TId>>, Self::Error> {
		self.find_one_by_text("normalized_name", name).await
	}
}
