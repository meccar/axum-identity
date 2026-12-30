use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::UserAccount;
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, TextColumn, TextLimit};
use crate::core::abstractions::user_account_store::{
	AdministratorLockout, FailedAccess, SignInCompletion, UserAccountStore,
};
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::BaseStore;
use crate::infra::stores::base_store::check_texts;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::transaction::QueryOn;

impl<DB, TId> SqlEntity<DB> for UserAccount<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> String: Encode<'q, DB> + Type<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
	for<'q> Option<i64>: Encode<'q, DB> + Type<DB>,
	for<'q> bool: Encode<'q, DB> + Type<DB>,
	for<'q> i32: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_accounts";
	const UNIQUE_KEYS: &'static [&'static [&'static str]] =
		&[&["normalized_user_name"], &["normalized_email"]];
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
		"auto_lockout_end",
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
			.bind("lockout_end", self.lockout_end)
			.bind("auto_lockout_end", self.auto_lockout_end)
			.bind("lockout_enabled", self.lockout_enabled)
			.bind("access_failed_count", self.access_failed_count);
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			("id", Some(self.id.to_string().into()), TextLimit::ID),
			(
				"user_name",
				self.user_name.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"normalized_user_name",
				self.normalized_user_name.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"email",
				self.email.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"normalized_email",
				self.normalized_email.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"password_hash",
				self.password_hash.as_deref().map(Into::into),
				TextLimit::LONG,
			),
			(
				"security_stamp",
				self.security_stamp.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"concurrency_stamp",
				self.concurrency_stamp.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"phone_number",
				self.phone_number.as_deref().map(Into::into),
				TextLimit::NAME,
			),
		]
	}
}

/// Columns that have statements of their own and change without a new concurrency stamp.
const LOCKOUT_COLUMNS: &[&str] = &["access_failed_count", "auto_lockout_end", "lockout_end"];

const CLEAR_FAILURES: &str = "access_failed_count = 0, auto_lockout_end = NULL";

/// Starts an update of `user_accounts`. No column here needs quoting on any backend.
fn update_users<DB: Dialect>() -> QueryBuilder<DB> {
	QueryBuilder::new("UPDATE user_accounts SET ")
}

/// Adds ` AND column = value`, where `None` matches `NULL`.
fn push_equals<'a, DB>(q: &mut QueryBuilder<DB>, column: &'static str, value: Option<&'a str>)
where
	DB: Dialect,
	&'a str: Encode<'a, DB> + Type<DB>,
{
	q.push(" AND ").push(column);
	match value {
		Some(value) => q.push(" = ").push_bind(value),
		None => q.push(" IS NULL"),
	};
}

/// The SQL store for users, their sessions and tokens.
pub type SqlUserAccountStore<DB, TId> = BaseStore<DB, UserAccount<TId>>;

impl<DB, TId> UserAccountStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserAccount<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'q> i32: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn find_by_email(&self, email: &str) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.find_one_by_text("normalized_email", email).await
	}

	async fn find_by_name(&self, name: &str) -> Result<Option<UserAccount<TId>>, Self::Error> {
		self.find_one_by_text("normalized_user_name", name).await
	}

	async fn update_if_unchanged(
		&self,
		user: &UserAccount<TId>,
		expected_stamp: Option<&str>,
	) -> Result<bool, Self::Error> {
		check_texts::<DB, UserAccount<TId>>(std::slice::from_ref(user))?;
		let mut q = update_users::<DB>();
		user.bind_columns(&mut ColumnBinder::update_except(
			&mut q,
			"id",
			LOCKOUT_COLUMNS,
		));
		q.push(" WHERE id = ").push_bind(user.id.clone());
		push_equals(&mut q, "concurrency_stamp", expected_stamp);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn record_failed_access(
		&self,
		user_id: &TId,
		failure: FailedAccess,
	) -> Result<(), Self::Error> {
		// The count before this failure that makes it the last one allowed.
		let last = failure.max_attempts.saturating_sub(1);
		let mut q = update_users::<DB>();
		// MySQL assigns from left to right, so the count has to change last.
		q.push("auto_lockout_end = CASE WHEN access_failed_count >= ")
			.push_bind(last)
			.push(" THEN ")
			.push_bind(failure.lockout_end)
			.push(" ELSE NULL END, access_failed_count = CASE WHEN access_failed_count >= ")
			.push_bind(last)
			.push(" THEN 0 ELSE access_failed_count + 1 END WHERE id = ")
			.push_bind(user_id.clone())
			.push(" AND lockout_enabled AND (auto_lockout_end IS NULL OR auto_lockout_end <= ")
			.push_bind(failure.now)
			.push(")")
			.build()
			.execute_on(self.pool())
			.await?;
		Ok(())
	}

	async fn reset_failed_access(&self, user_id: &TId) -> Result<bool, Self::Error> {
		let mut q = update_users::<DB>();
		q.push(CLEAR_FAILURES)
			.push(" WHERE id = ")
			.push_bind(user_id.clone());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn set_lockout_end(
		&self,
		user_id: &TId,
		lockout: Option<AdministratorLockout<'_>>,
	) -> Result<bool, Self::Error> {
		let mut q = update_users::<DB>();
		q.push("lockout_end = ");
		match lockout {
			Some(lockout) => q
				.push_bind(lockout.end)
				.push(", security_stamp = ")
				.push_bind(lockout.security_stamp)
				.push(", concurrency_stamp = ")
				.push_bind(lockout.concurrency_stamp),
			None => q.push("NULL, ").push(CLEAR_FAILURES),
		};
		q.push(" WHERE id = ").push_bind(user_id.clone());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn upgrade_password_hash(
		&self,
		verified: &UserAccount<TId>,
		password_hash: &str,
	) -> Result<bool, Self::Error> {
		let mut q = update_users::<DB>();
		q.push("password_hash = ")
			.push_bind(password_hash)
			.push(" WHERE id = ")
			.push_bind(verified.id.clone());
		push_equals(&mut q, "password_hash", verified.password_hash.as_deref());
		push_equals(&mut q, "security_stamp", verified.security_stamp.as_deref());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn complete_sign_in(
		&self,
		verified: &UserAccount<TId>,
		completion: SignInCompletion,
	) -> Result<bool, Self::Error> {
		let mut q = update_users::<DB>();
		q.push(if completion.reset_failures {
			CLEAR_FAILURES
		} else {
			// Changes nothing, but waits for a change that is being committed.
			"access_failed_count = access_failed_count"
		});
		q.push(" WHERE id = ").push_bind(verified.id.clone());
		push_equals(&mut q, "security_stamp", verified.security_stamp.as_deref());
		push_equals(
			&mut q,
			"concurrency_stamp",
			verified.concurrency_stamp.as_deref(),
		);
		q.push(" AND (lockout_end IS NULL OR lockout_end <= ")
			.push_bind(completion.now)
			.push(")");
		if completion.check_auto_lockout {
			q.push(" AND (NOT lockout_enabled OR auto_lockout_end IS NULL OR auto_lockout_end <= ")
				.push_bind(completion.now)
				.push(")");
		}
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}
}
