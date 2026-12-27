use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::security_token_store::{
	Contact, ContactConfirmation, NewSecurityToken, PasswordReset, SecurityTokenStore,
};
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;
use crate::core::security_token::TokenPurpose;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::session_store::push_current_user;
use crate::infra::stores::transaction::{QueryAsOn, QueryOn, TransactionConnection};

/// Matches a token `t` that belongs to user `u` as the user is now. The caller adds the hash,
/// purpose and time.
pub(super) const LIVE: &str = "t.user_id = u.id AND t.security_stamp = u.security_stamp";

/// Binds a value that a query over several tables compares a text column with.
///
/// `SQLite` notes which values its planner looked at. `SQLx` clears them after each use, and `SQLite`
/// then prepares the statement again the next time, behind a lock of the whole process: more
/// requests at once got slower instead of faster. The planner does not look into a subquery.
pub(super) fn push_value<'a, DB>(q: &mut QueryBuilder<DB>, value: &'a str)
where
	DB: Dialect,
	&'a str: Encode<'a, DB> + Type<DB>,
{
	if DB::NAME == "SQLite" {
		q.push("(SELECT ").push_bind(value).push(")");
	} else {
		q.push_bind(value);
	}
}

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
	q.push(" AND t.token_hash = ");
	push_value(q, token_hash);
	push_live(q, purpose, now);
}

/// Adds the purpose and time to a statement about tokens `t`.
pub(super) fn push_live<'a, DB>(q: &mut QueryBuilder<DB>, purpose: TokenPurpose, now: i64)
where
	DB: Dialect,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	q.push(" AND t.purpose = ");
	push_value(q, purpose.as_str());
	q.push(" AND t.expires_at > ")
		.push_bind(now)
		.push(" AND (t.idle_expires_at IS NULL OR t.idle_expires_at > ")
		.push_bind(now)
		.push(")");
}

/// How often a sign-out is tried when the database ends it because of a deadlock.
const DELETE_ATTEMPTS: usize = 10;

/// Runs one `DELETE`, and repeats it after a deadlock with a request that uses one of the tokens. The
/// database has then undone the statement, and a sign-out must not fail because a thief is busy.
async fn delete_tokens<DB>(
	pool: &Pool<DB>,
	delete: impl Fn() -> QueryBuilder<DB>,
) -> Result<u64, sqlx::Error>
where
	DB: Dialect,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	let mut attempt = 1;
	loop {
		match delete().build().execute_on(pool).await {
			Err(error) if attempt < DELETE_ATTEMPTS && is_deadlock(&error) => attempt += 1,
			result => return Ok(result?.rows_affected()),
		}
	}
}

/// `PostgreSQL` has a code of its own. `MySQL` uses the one for "try the transaction again".
fn is_deadlock(error: &sqlx::Error) -> bool {
	let code = error
		.as_database_error()
		.and_then(sqlx::error::DatabaseError::code);
	matches!(code.as_deref(), Some("40P01" | "40001"))
}

/// How many expired tokens are deleted in one transaction.
const CLEAN_UP_BATCH: usize = 500;

impl<DB, TId> SecurityTokenStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: UserAccountStore<TId, Error = sqlx::Error>,
	UserAccount<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'r> (String,): FromRow<'r, <DB as Database>::Row>,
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
		let result = q.build().execute_on(self.pool()).await?;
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
		q.build_query_as().fetch_optional_on(self.pool()).await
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
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn confirm_contact(
		&self,
		confirmation: ContactConfirmation<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let purpose = confirmation.contact.purpose().as_str();
		let (confirmed, address) = match confirmation.contact {
			Contact::Email => ("email_confirmed", "email"),
			Contact::Phone => ("phone_number_confirmed", "phone_number"),
		};
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		// The user first, as everywhere. This also makes parallel calls wait for each other.
		let mut q = QueryBuilder::<DB>::new(format!(
			"UPDATE user_accounts AS u SET {confirmed} = TRUE, concurrency_stamp = "
		));
		q.push_bind(confirmation.concurrency_stamp);
		push_current_user(
			&mut q,
			confirmation.user_id,
			confirmation.security_stamp,
			confirmation.now,
		);
		q.push(format!(" AND u.{address} = "))
			.push_bind(confirmation.address);
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		// Whoever deletes the token has used it. For anyone else, the transaction is undone.
		let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
		q.push_bind(confirmation.token_hash)
			.push(" AND user_id = ")
			.push_bind(confirmation.user_id.clone())
			.push(" AND purpose = ")
			.push_bind(purpose)
			.push(" AND security_stamp = ")
			.push_bind(confirmation.security_stamp)
			.push(" AND expires_at > ")
			.push_bind(confirmation.now);
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		// One by one by primary key: a condition on the user would lock the user's sessions too on
		// `MySQL`, and deadlock with a sign-out. Expired ones are left to the clean-up for the same reason.
		let mut q =
			QueryBuilder::<DB>::new("SELECT token_hash FROM security_tokens WHERE user_id = ");
		q.push_bind(confirmation.user_id.clone())
			.push(" AND purpose = ")
			.push_bind(purpose)
			.push(" AND expires_at > ")
			.push_bind(confirmation.now)
			.push(" ORDER BY token_hash");
		let others: Vec<(String,)> = q.build_query_as().fetch_all(&mut *tx).await?;
		for (token_hash,) in &others {
			let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
			q.push_bind(token_hash.as_str());
			q.build().execute(&mut *tx).await?;
		}
		tx.commit().await?;
		connection.release();
		Ok(true)
	}

	async fn revoke_token(
		&self,
		token_hash: &str,
		purpose: TokenPurpose,
	) -> Result<bool, sqlx::Error> {
		let deleted = delete_tokens(self.pool(), || {
			let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
			q.push_bind(token_hash)
				.push(" AND purpose = ")
				.push_bind(purpose.as_str());
			q
		});
		Ok(deleted.await? > 0)
	}

	async fn revoke_tokens(
		&self,
		user_id: &TId,
		purpose: TokenPurpose,
	) -> Result<u64, sqlx::Error> {
		delete_tokens(self.pool(), || {
			let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE user_id = ");
			q.push_bind(user_id.clone())
				.push(" AND purpose = ")
				.push_bind(purpose.as_str());
			q
		})
		.await
	}

	async fn delete_expired_tokens(&self, now: i64) -> Result<u64, sqlx::Error> {
		let mut deleted = 0;
		// Read first, then delete by primary key. A `DELETE` with a range also locks the next live
		// token on `MySQL`, and deadlocks with whoever is just using or revoking it. A session without
		// an idle limit has NULL, which no comparison matches.
		for column in ["expires_at", "idle_expires_at"] {
			loop {
				let mut q = QueryBuilder::<DB>::new(format!(
					"SELECT token_hash FROM security_tokens WHERE {column} <= "
				));
				q.push_bind(now).push(format!(" LIMIT {CLEAN_UP_BATCH}"));
				let mut expired: Vec<(String,)> =
					q.build_query_as().fetch_all_on(self.pool()).await?;
				// In one order, so that two clean-ups cannot wait for each other.
				expired.sort_unstable();
				let mut connection = TransactionConnection::acquire(self.pool()).await?;
				let mut tx = connection.begin().await?;
				for (token_hash,) in &expired {
					let mut q =
						QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
					q.push_bind(token_hash.as_str());
					// Again, because a session may have been extended since.
					q.push(format!(" AND {column} <= ")).push_bind(now);
					deleted += q.build().execute(&mut *tx).await?.rows_affected();
				}
				tx.commit().await?;
				connection.release();
				if expired.len() < CLEAN_UP_BATCH {
					break;
				}
			}
		}
		Ok(deleted)
	}
}
