use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::security_token_store::{
	NewSecurityToken, PasswordReset, SecurityTokenStore,
};
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;
use crate::core::security_token::TokenPurpose;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;

/// Matches a token `t` that belongs to user `u` as the user is now. The caller adds the hash,
/// purpose and time.
pub(super) const LIVE: &str = "t.user_id = u.id AND t.security_stamp = u.security_stamp";

/// Adds the hash, purpose and time to a statement about token `t`. Only a session can have an idle
/// limit.
pub(super) fn push_token<'a, DB>(
	q: &mut QueryBuilder<DB>,
	token_hash: &'a str,
	purpose: TokenPurpose,
	now: i64,
) where
	DB: Dialect,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	q.push(" AND t.token_hash = ")
		.push_bind(token_hash)
		.push(" AND t.purpose = ")
		.push_bind(purpose.as_str())
		.push(" AND t.expires_at > ")
		.push_bind(now)
		.push(" AND (t.idle_expires_at IS NULL OR t.idle_expires_at > ")
		.push_bind(now)
		.push(")");
}

impl<DB, TId> SecurityTokenStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: UserAccountStore<TId, Error = sqlx::Error>,
	UserAccount<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	async fn issue_token(&self, token: NewSecurityToken<'_, TId>) -> Result<bool, sqlx::Error> {
		// Selecting from the user checks the stamp in the same statement as the insert.
		let mut q = QueryBuilder::<DB>::new(
			"INSERT INTO security_tokens \
			 (token_hash, user_id, purpose, security_stamp, created_at, expires_at) SELECT ",
		);
		q.push_bind(token.token_hash)
			.push(", id, ")
			.push_bind(token.purpose.as_str())
			.push(", security_stamp, ")
			.push_bind(token.created_at)
			.push(", ")
			.push_bind(token.expires_at)
			.push(" FROM user_accounts WHERE id = ")
			.push_bind(token.user_id.clone())
			.push(" AND security_stamp = ")
			.push_bind(token.security_stamp);
		let result = q.build().execute(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn find_token_owner(
		&self,
		token_hash: &str,
		purpose: TokenPurpose,
		now: i64,
	) -> Result<Option<UserAccount<TId>>, sqlx::Error> {
		let columns: Vec<_> = UserAccount::<TId>::COLUMNS
			.iter()
			.map(|column| format!("u.{column}"))
			.collect();
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM user_accounts u, security_tokens t WHERE {LIVE}",
			columns.join(", ")
		));
		push_token(&mut q, token_hash, purpose, now);
		q.build_query_as().fetch_optional(self.pool()).await
	}

	async fn reset_password(&self, reset: PasswordReset<'_, TId>) -> Result<bool, sqlx::Error> {
		// Every backend locks the user row before it decides. A second request with the same token
		// therefore sees the new security stamp, which no longer matches the token's.
		let mut q = QueryBuilder::<DB>::new("UPDATE user_accounts ");
		// PostgreSQL and SQLite want `AS`; MySQL accepts it.
		q.push("AS u SET password_hash = ")
			.push_bind(reset.password_hash)
			.push(", security_stamp = ")
			.push_bind(reset.security_stamp)
			.push(", concurrency_stamp = ")
			.push_bind(reset.concurrency_stamp)
			.push(" WHERE u.id = ")
			.push_bind(reset.user_id.clone())
			.push(" AND (u.lockout_end IS NULL OR u.lockout_end <= ")
			.push_bind(reset.now)
			.push(") AND EXISTS (SELECT 1 FROM security_tokens t WHERE ")
			.push(LIVE);
		push_token(
			&mut q,
			reset.token_hash,
			TokenPurpose::PasswordReset,
			reset.now,
		);
		q.push(")");
		let result = q.build().execute(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn revoke_token(
		&self,
		token_hash: &str,
		purpose: TokenPurpose,
	) -> Result<bool, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
		q.push_bind(token_hash)
			.push(" AND purpose = ")
			.push_bind(purpose.as_str());
		let result = q.build().execute(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn revoke_tokens(
		&self,
		user_id: &TId,
		purpose: TokenPurpose,
	) -> Result<u64, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE user_id = ");
		q.push_bind(user_id.clone())
			.push(" AND purpose = ")
			.push_bind(purpose.as_str());
		Ok(q.build().execute(self.pool()).await?.rows_affected())
	}

	async fn delete_expired_tokens(&self, now: i64) -> Result<u64, sqlx::Error> {
		let mut deleted = 0;
		// Two statements, because MySQL would read and lock the whole table for an `OR`. A session
		// without an idle limit has NULL, which no comparison matches.
		for column in ["expires_at", "idle_expires_at"] {
			let mut q =
				QueryBuilder::<DB>::new(format!("DELETE FROM security_tokens WHERE {column} <= "));
			q.push_bind(now);
			deleted += q.build().execute(self.pool()).await?.rows_affected();
		}
		Ok(deleted)
	}
}
