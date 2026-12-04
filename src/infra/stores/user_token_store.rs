use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::abstractions::user_token_store::UserTokenStore;
use crate::core::entities::UserToken;
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;

impl<DB, TId> SqlEntity<DB> for UserToken<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_tokens";
	const COLUMNS: &'static [&'static str] = &["user_id", "login_provider", "name", "value"];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("user_id", self.user_id.clone())
			.bind("login_provider", self.login_provider.clone())
			.bind("name", self.name.clone())
			.bind("value", self.value.clone());
	}
}

pub type SqlUserTokenStore<DB, TId> = BaseStore<DB, UserToken<TId>>;

impl<DB, TId> UserTokenStore<TId> for BaseStore<DB, UserToken<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserToken<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn set_token(&self, token: &UserToken<TId>) -> Result<(), Self::Error> {
		<Self as crate::core::abstractions::repository::Repository<UserToken<TId>>>::create(
			self, token,
		)
		.await
	}

	async fn get_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<Option<UserToken<TId>>, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE user_id = ",
			UserToken::<TId>::COLUMNS.join(", "),
			UserToken::<TId>::TABLE
		));
		q.push_bind(user_id.clone())
			.push(" AND login_provider = ")
			.push_bind(login_provider)
			.push(" AND name = ")
			.push_bind(name)
			.build_query_as::<UserToken<TId>>()
			.fetch_optional(self.pool())
			.await
	}

	async fn remove_token(
		&self,
		user_id: &TId,
		login_provider: &str,
		name: &str,
	) -> Result<bool, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_tokens WHERE user_id = ");
		q.push_bind(user_id.clone())
			.push(" AND login_provider = ")
			.push_bind(login_provider)
			.push(" AND name = ")
			.push_bind(name);
		let result = q.build().execute(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn remove_tokens(&self, user_id: &TId) -> Result<usize, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_tokens WHERE user_id = ");
		let result = q
			.push_bind(user_id.clone())
			.build()
			.execute(self.pool())
			.await?;
		usize::try_from(result.rows_affected())
			.map_err(|error| sqlx::Error::Protocol(error.to_string()))
	}
}
