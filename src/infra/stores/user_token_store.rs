use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::{Entity, Repository};
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, SqlKey, TextColumn, TextLimit};
use crate::core::abstractions::user_token_store::UserTokenStore;
use crate::core::entities::{UserToken, UserTokenKey};
use crate::infra::helpers::sql_entity::{ColumnBinder, KeyBinder};
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::transaction::{QueryAsOn, QueryOn};

impl<DB, TId> SqlEntity<DB> for UserToken<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_tokens";
	const KEY_COLUMNS: &'static [&'static str] = &["user_id", "login_provider", "name"];
	const COLUMNS: &'static [&'static str] = &["user_id", "login_provider", "name", "value"];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("user_id", self.user_id.clone())
			.bind("login_provider", self.login_provider.clone())
			.bind("name", self.name.clone())
			.bind("value", self.value.clone());
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			(
				"user_id",
				Some(self.user_id.to_string().into()),
				TextLimit::ID,
			),
			(
				"login_provider",
				Some(self.login_provider.as_str().into()),
				TextLimit::PROVIDER,
			),
			("name", Some(self.name.as_str().into()), TextLimit::NAME),
			(
				"value",
				self.value.as_deref().map(Into::into),
				TextLimit::LONG,
			),
		]
	}
}

impl<DB, TId> SqlKey<DB> for UserTokenKey<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
{
	fn bind_key(&self, b: &mut KeyBinder<'_, DB>) {
		b.bind(self.user_id.clone())
			.bind(self.login_provider.clone())
			.bind(self.name.clone());
	}
}

const MAX_TRIES: u32 = 10;

/// `MySQL` reports a deadlock as 40001, and `PostgreSQL` as 40P01.
fn is_deadlock(error: &sqlx::Error) -> bool {
	error
		.as_database_error()
		.and_then(sqlx::error::DatabaseError::code)
		.is_some_and(|code| code == "40001" || code == "40P01")
}

/// The SQL store for tokens of other services.
pub type SqlUserTokenStore<DB, TId> = BaseStore<DB, UserToken<TId>>;

impl<DB, TId> UserTokenStore<TId> for BaseStore<DB, UserToken<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserToken<TId>: Entity<Id = UserTokenKey<TId>> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn set_token(&self, token: &UserToken<TId>) -> Result<(), Self::Error> {
		// One statement, so that simultaneous calls cannot fail or mix. The key includes the user,
		// so no token of another user can be reached.
		let token = std::slice::from_ref(token);
		let mut tries = 1;
		loop {
			let result = self.bulk_upsert(token, UserToken::<TId>::KEY_COLUMNS).await;
			match result {
				// MySQL can pick this statement to end a deadlock with a simultaneous removal. It
				// changed nothing then, and can simply run again.
				Err(error) if tries < MAX_TRIES && is_deadlock(&error) => tries += 1,
				result => return result.map(drop),
			}
		}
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
			.fetch_optional_on(self.pool())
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
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn remove_tokens(&self, user_id: &TId) -> Result<usize, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_tokens WHERE user_id = ");
		let result = q
			.push_bind(user_id.clone())
			.build()
			.execute_on(self.pool())
			.await?;
		usize::try_from(result.rows_affected())
			.map_err(|error| sqlx::Error::Protocol(error.to_string()))
	}
}
