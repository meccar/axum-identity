use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::UserAccount;
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;

impl<DB, TId> SqlEntity<DB> for UserAccount<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
	for<'q> bool: Encode<'q, DB> + Type<DB>,
	for<'q> i32: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_accounts";
	const COLUMNS: &'static [&'static str] = &[
		"id",
		"user_name",
		"normalized_user_name",
		"email",
		"normalized_email",
		"email_confirmed",
		"password_hash",
		"security_stamp",
		"concurrency_stamp",
		"phone_number",
		"phone_number_confirmed",
		"two_factor_enabled",
		"lockout_end",
		"lockout_enabled",
		"access_failed_count",
	];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("id", self.id.clone())
			.bind("user_name", self.user_name.clone())
			.bind("normalized_user_name", self.normalized_user_name.clone())
			.bind("email", self.email.clone())
			.bind("normalized_email", self.normalized_email.clone())
			.bind("email_confirmed", self.email_confirmed)
			.bind("password_hash", self.password_hash.clone())
			.bind("security_stamp", self.security_stamp.clone())
			.bind("concurrency_stamp", self.concurrency_stamp.clone())
			.bind("phone_number", self.phone_number.clone())
			.bind("phone_number_confirmed", self.phone_number_confirmed)
			.bind("two_factor_enabled", self.two_factor_enabled)
			.bind("lockout_end", self.lockout_end.clone())
			.bind("lockout_enabled", self.lockout_enabled)
			.bind("access_failed_count", self.access_failed_count);
	}
}

pub type SqlUserAccountStore<DB, TId> = BaseStore<DB, UserAccount<TId>>;

impl<DB, TId> UserAccountStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserAccount<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn find_by_email(&self, email: &str) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.find_one_by("normalized_email", email).await
	}

	async fn find_by_name(&self, name: &str) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.find_one_by("normalized_user_name", name).await
	}
}
