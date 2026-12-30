use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, SqlKey, TextColumn, TextLimit};
use crate::core::abstractions::user_login_store::UserLoginStore;
use crate::core::entities::{UserLogin, UserLoginKey};
use crate::infra::helpers::sql_entity::{ColumnBinder, KeyBinder};
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::transaction::{QueryAsOn, QueryOn};

impl<DB, TId> SqlEntity<DB> for UserLogin<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_logins";
	const KEY_COLUMNS: &'static [&'static str] = &["login_provider", "provider_key"];
	const COLUMNS: &'static [&'static str] = &[
		"login_provider",
		"provider_key",
		"provider_display_name",
		"user_id",
	];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("login_provider", self.login_provider.clone())
			.bind("provider_key", self.provider_key.clone())
			.bind("provider_display_name", self.provider_display_name.clone())
			.bind("user_id", self.user_id.clone());
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			(
				"login_provider",
				Some(self.login_provider.as_str().into()),
				TextLimit::PROVIDER,
			),
			(
				"provider_key",
				Some(self.provider_key.as_str().into()),
				TextLimit::NAME,
			),
			(
				"provider_display_name",
				Some(self.provider_display_name.as_str().into()),
				TextLimit::NAME,
			),
			(
				"user_id",
				Some(self.user_id.to_string().into()),
				TextLimit::ID,
			),
		]
	}
}

impl<DB> SqlKey<DB> for UserLoginKey
where
	DB: Dialect,
	for<'q> String: Encode<'q, DB> + Type<DB>,
{
	fn bind_key(&self, b: &mut KeyBinder<'_, DB>) {
		b.bind(self.login_provider.clone())
			.bind(self.provider_key.clone());
	}
}

/// The SQL store for external logins.
pub type SqlUserLoginStore<DB, TId> = BaseStore<DB, UserLogin<TId>>;

impl<DB, TId> UserLoginStore<TId> for BaseStore<DB, UserLogin<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserLogin<TId>: Entity<Id = UserLoginKey> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn add_login(&self, login: &UserLogin<TId>) -> Result<(), Self::Error> {
		<Self as crate::core::abstractions::repository::Repository<UserLogin<TId>>>::create(
			self, login,
		)
		.await
	}

	async fn remove_login(
		&self,
		user_id: &TId,
		login_provider: &str,
		provider_key: &str,
	) -> Result<bool, Self::Error> {
		let mut q =
			sqlx::QueryBuilder::<DB>::new("DELETE FROM user_logins WHERE login_provider = ");
		q.push_bind(login_provider)
			.push(" AND provider_key = ")
			.push_bind(provider_key)
			.push(" AND user_id = ")
			.push_bind(user_id.clone());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn get_logins(&self, user_id: &TId) -> Result<Vec<UserLogin<TId>>, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE user_id = ",
			UserLogin::<TId>::COLUMNS.join(", "),
			UserLogin::<TId>::TABLE
		));
		q.push_bind(user_id.clone())
			.build_query_as::<UserLogin<TId>>()
			.fetch_all_on(self.pool())
			.await
	}

	async fn find_by_login(
		&self,
		login_provider: &str,
		provider_key: &str,
	) -> Result<Option<UserLogin<TId>>, Self::Error> {
		// No login can have one, and PostgreSQL would fail.
		if login_provider.contains('\0') || provider_key.contains('\0') {
			return Ok(None);
		}
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE login_provider = ",
			UserLogin::<TId>::COLUMNS.join(", "),
			UserLogin::<TId>::TABLE
		));
		q.push_bind(login_provider)
			.push(" AND provider_key = ")
			.push_bind(provider_key)
			.build_query_as::<UserLogin<TId>>()
			.fetch_optional_on(self.pool())
			.await
	}
}
