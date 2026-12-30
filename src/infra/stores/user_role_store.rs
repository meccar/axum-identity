use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, SqlKey, TextColumn, TextLimit};
use crate::core::abstractions::user_role_store::UserRoleStore;
use crate::core::entities::{UserRole, UserRoleKey};
use crate::infra::helpers::sql_entity::{ColumnBinder, KeyBinder};
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::transaction::{QueryAsOn, QueryOn};

impl<DB, TId> SqlEntity<DB> for UserRole<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
{
	const TABLE: &'static str = "user_roles";
	const KEY_COLUMNS: &'static [&'static str] = &["user_id", "role_id"];
	const COLUMNS: &'static [&'static str] = &["user_id", "role_id"];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("user_id", self.user_id.clone())
			.bind("role_id", self.role_id.clone());
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			(
				"user_id",
				Some(self.user_id.to_string().into()),
				TextLimit::ID,
			),
			(
				"role_id",
				Some(self.role_id.to_string().into()),
				TextLimit::ID,
			),
		]
	}
}

impl<DB, TId> SqlKey<DB> for UserRoleKey<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
{
	fn bind_key(&self, b: &mut KeyBinder<'_, DB>) {
		b.bind(self.user_id.clone()).bind(self.role_id.clone());
	}
}

/// The SQL store for role assignments.
pub type SqlUserRoleStore<DB, TId> = BaseStore<DB, UserRole<TId>>;

impl<DB, TId> UserRoleStore<TId> for BaseStore<DB, UserRole<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserRole<TId>: Entity<Id = UserRoleKey<TId>> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn add_to_role(&self, user_role: &UserRole<TId>) -> Result<(), Self::Error> {
		<Self as crate::core::abstractions::repository::Repository<UserRole<TId>>>::create(
			self, user_role,
		)
		.await
	}

	async fn remove_from_role(&self, user_id: &TId, role_id: &TId) -> Result<bool, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_roles WHERE user_id = ");
		q.push_bind(user_id.clone())
			.push(" AND role_id = ")
			.push_bind(role_id.clone());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn get_roles_for_user(&self, user_id: &TId) -> Result<Vec<UserRole<TId>>, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE user_id = ",
			UserRole::<TId>::COLUMNS.join(", "),
			UserRole::<TId>::TABLE
		));
		q.push_bind(user_id.clone())
			.build_query_as::<UserRole<TId>>()
			.fetch_all_on(self.pool())
			.await
	}

	async fn get_users_in_role(&self, role_id: &TId) -> Result<Vec<UserRole<TId>>, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE role_id = ",
			UserRole::<TId>::COLUMNS.join(", "),
			UserRole::<TId>::TABLE
		));
		q.push_bind(role_id.clone())
			.build_query_as::<UserRole<TId>>()
			.fetch_all_on(self.pool())
			.await
	}
}
