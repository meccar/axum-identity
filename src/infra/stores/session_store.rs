use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::security_token_store::SecurityTokenStore;
use crate::core::abstractions::session_store::{
	IdleExtension, MAX_LISTED_SESSIONS, NewSession, SessionEmailChange, SessionPasswordChange,
	SessionRenewal, SessionStore, StoredSession,
};
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::entities::UserAccount;
use crate::core::security_token::TokenPurpose;
use crate::core::session::SessionInfo;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::security_token_store::{LIVE, push_live, push_token};
use crate::infra::stores::transaction::{QueryAsOn, QueryOn, TransactionConnection};

pub(super) const SESSION: TokenPurpose = TokenPurpose::Session;

/// ID, time and methods of the proof, end, start and last use.
type Details = (
	Option<String>,
	Option<i64>,
	Option<String>,
	i64,
	i64,
	Option<i64>,
);

/// Adds the condition that no administrator's lockout of user `u` is in force.
pub(super) fn push_not_locked<'q, DB>(q: &mut QueryBuilder<DB>, now: i64)
where
	DB: Dialect,
	i64: Encode<'q, DB> + Type<DB>,
{
	q.push(" AND (u.lockout_end IS NULL OR u.lockout_end <= ")
		.push_bind(now)
		.push(")");
}

/// Starts an update of one session, before `SET`. `t` is its alias.
pub(super) fn update_session<DB: Dialect>() -> QueryBuilder<DB> {
	// PostgreSQL and SQLite want `AS`; MySQL accepts it.
	QueryBuilder::new("UPDATE security_tokens AS t SET ")
}

/// Runs an update of one user and then one of a session, or neither if one of them matches no row.
///
/// The user comes first, as everywhere: another order can deadlock on `MySQL`.
pub(super) async fn update_user_and_session<DB>(
	pool: &Pool<DB>,
	mut user: QueryBuilder<DB>,
	mut session: QueryBuilder<DB>,
) -> Result<bool, sqlx::Error>
where
	DB: Dialect,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	// Dropping the transaction without a commit undoes it.
	let mut connection = TransactionConnection::acquire(pool).await?;
	let mut tx = connection.begin().await?;
	for q in [&mut user, &mut session] {
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
	}
	tx.commit().await?;
	connection.release();
	Ok(true)
}

/// Limits an update of user `u` to the user with this security stamp, unless an administrator has
/// locked them.
pub(super) fn push_current_user<'a, DB, TId>(
	q: &mut QueryBuilder<DB>,
	user_id: &TId,
	security_stamp: &'a str,
	now: i64,
) where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	q.push(" WHERE u.id = ")
		.push_bind(user_id.clone())
		.push(" AND u.security_stamp = ")
		.push_bind(security_stamp);
	push_not_locked(q, now);
}

/// Limits an update of session `t` to the one with this token, if it is live and belongs to the
/// user of [`push_current_user`].
pub(super) fn push_session_of<'a, DB, TId>(
	q: &mut QueryBuilder<DB>,
	user_id: &TId,
	security_stamp: &'a str,
	token_hash: &'a str,
	purpose: TokenPurpose,
	now: i64,
) where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	q.push(" WHERE t.user_id = ")
		.push_bind(user_id.clone())
		.push(" AND t.security_stamp = ")
		.push_bind(security_stamp);
	push_token(q, token_hash, purpose, now);
}

/// Gives user `u` another address and new stamps. `confirmed` is an SQL constant.
fn change_email<'a, DB, TId>(
	change: &SessionEmailChange<'a, TId>,
	confirmed: &'static str,
) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	let mut q = QueryBuilder::<DB>::new("UPDATE user_accounts AS u SET email = ");
	q.push_bind(change.email)
		.push(", normalized_email = ")
		.push_bind(change.normalized_email)
		.push(", email_confirmed = ")
		.push(confirmed)
		.push(", security_stamp = ")
		.push_bind(change.security_stamp)
		.push(", concurrency_stamp = ")
		.push_bind(change.concurrency_stamp);
	push_current_user(
		&mut q,
		change.user_id,
		change.old_security_stamp,
		change.now,
	);
	q
}

/// Gives the session in which the address changes the new token and stamp, so that it alone survives.
fn keep_session<'a, DB, TId>(change: &SessionEmailChange<'a, TId>) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	let mut q = update_session::<DB>();
	q.push("token_hash = ")
		.push_bind(change.new_token_hash)
		.push(", security_stamp = ")
		.push_bind(change.security_stamp);
	push_session_of(
		&mut q,
		change.user_id,
		change.old_security_stamp,
		change.old_token_hash,
		SESSION,
		change.now,
	);
	q
}

/// Stores a session, or a challenge that can become one.
pub(super) fn insert_session<'a, DB, TId>(
	session: &NewSession<'a, TId>,
	purpose: TokenPurpose,
) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	Option<&'a str>: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
	Option<i64>: Encode<'a, DB> + Type<DB>,
{
	// Selecting from the user checks the stamp in the same statement as the insert.
	let mut q = QueryBuilder::<DB>::new(
		"INSERT INTO security_tokens (token_hash, user_id, purpose, security_stamp, \
		 created_at, expires_at, session_id, authenticated_at, auth_methods, idle_expires_at) \
		 SELECT ",
	);
	q.push_bind(session.token_hash)
		.push(", id, ")
		.push_bind(purpose.as_str())
		.push(", security_stamp, ")
		.push_bind(session.created_at)
		.push(", ")
		.push_bind(session.expires_at)
		.push(", ")
		.push_bind(session.session_id)
		.push(", ")
		.push_bind(session.authenticated_at)
		.push(", ")
		.push_bind(session.auth_methods)
		.push(", ")
		.push_bind(session.idle_expires_at)
		.push(" FROM user_accounts WHERE id = ")
		.push_bind(session.user_id.clone())
		.push(" AND security_stamp = ")
		.push_bind(session.security_stamp);
	q
}

/// Finds a live session or challenge with its owner.
pub(super) fn select_session<'a, DB, TId>(
	token_hash: &'a str,
	purpose: TokenPurpose,
	now: i64,
) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserAccount<TId>: SqlEntity<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	let columns: Vec<_> = UserAccount::<TId>::COLUMNS
		.iter()
		.map(|column| format!("u.{column}"))
		.collect();
	let mut q = QueryBuilder::<DB>::new(format!(
		"SELECT {}, t.session_id, t.authenticated_at, t.auth_methods, t.idle_expires_at, \
		 t.expires_at FROM user_accounts u, security_tokens t WHERE {LIVE}",
		columns.join(", ")
	));
	push_token(&mut q, token_hash, purpose, now);
	push_not_locked(&mut q, now);
	q
}

impl<DB, TId> SessionStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: SecurityTokenStore<TId, Error = sqlx::Error>,
	UserAccount<TId>: SqlEntity<DB>,
	StoredSession<TId>: for<'r> FromRow<'r, DB::Row>,
	Details: for<'r> FromRow<'r, DB::Row>,
	(String,): for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'q> Option<&'q str>: Encode<'q, DB> + Type<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'q> Option<i64>: Encode<'q, DB> + Type<DB>,
	for<'q> i32: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	async fn issue_session(&self, session: NewSession<'_, TId>) -> Result<bool, sqlx::Error> {
		let mut q = insert_session::<DB, TId>(&session, SESSION);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn find_session(
		&self,
		token_hash: &str,
		now: i64,
	) -> Result<Option<StoredSession<TId>>, sqlx::Error> {
		let mut q = select_session::<DB, TId>(token_hash, SESSION, now);
		q.build_query_as().fetch_optional_on(self.pool()).await
	}

	async fn extend_session(
		&self,
		token_hash: &str,
		extension: IdleExtension,
	) -> Result<bool, sqlx::Error> {
		let mut q = update_session::<DB>();
		q.push("idle_expires_at = ")
			.push_bind(extension.idle_expires_at)
			.push(", last_used_at = ")
			.push_bind(extension.now)
			// Never true for NULL. The limit itself is checked with the token below.
			.push(" WHERE t.idle_expires_at < ")
			.push_bind(extension.only_before);
		push_token(&mut q, token_hash, SESSION, extension.now);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn count_session_attempt(
		&self,
		token_hash: &str,
		now: i64,
		max_attempts: i32,
	) -> Result<bool, sqlx::Error> {
		let mut q = update_session::<DB>();
		q.push("attempts = t.attempts + 1 WHERE t.attempts < ")
			.push_bind(max_attempts);
		push_token(&mut q, token_hash, SESSION, now);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn uncount_session_attempt(&self, token_hash: &str) -> Result<(), sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(
			"UPDATE security_tokens SET attempts = attempts - 1 WHERE attempts > 0 AND token_hash = ",
		);
		q.push_bind(token_hash)
			.push(" AND purpose = ")
			.push_bind(SESSION.as_str());
		q.build().execute_on(self.pool()).await?;
		Ok(())
	}

	async fn end_exhausted_session(
		&self,
		token_hash: &str,
		max_attempts: i32,
	) -> Result<bool, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new("DELETE FROM security_tokens WHERE token_hash = ");
		q.push_bind(token_hash)
			.push(" AND purpose = ")
			.push_bind(SESSION.as_str())
			.push(" AND attempts >= ")
			.push_bind(max_attempts);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn renew_session(&self, renewal: SessionRenewal<'_, TId>) -> Result<bool, sqlx::Error> {
		// Changes nothing, but waits for a change that is being committed.
		let mut user = QueryBuilder::<DB>::new(
			"UPDATE user_accounts AS u SET access_failed_count = access_failed_count",
		);
		push_current_user(
			&mut user,
			renewal.user_id,
			renewal.security_stamp,
			renewal.now,
		);
		let mut session = update_session::<DB>();
		session
			.push("token_hash = ")
			.push_bind(renewal.new_token_hash)
			.push(", authenticated_at = ")
			.push_bind(renewal.now)
			.push(", auth_methods = ")
			.push_bind(renewal.auth_methods)
			.push(", attempts = 0");
		push_session_of(
			&mut session,
			renewal.user_id,
			renewal.security_stamp,
			renewal.old_token_hash,
			SESSION,
			renewal.now,
		);
		update_user_and_session(self.pool(), user, session).await
	}

	async fn change_password_in_session(
		&self,
		change: SessionPasswordChange<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let mut user = QueryBuilder::<DB>::new("UPDATE user_accounts AS u SET password_hash = ");
		user.push_bind(change.password_hash)
			.push(", security_stamp = ")
			.push_bind(change.security_stamp)
			.push(", concurrency_stamp = ")
			.push_bind(change.concurrency_stamp);
		push_current_user(
			&mut user,
			change.user_id,
			change.old_security_stamp,
			change.now,
		);
		let mut session = update_session::<DB>();
		session
			.push("token_hash = ")
			.push_bind(change.new_token_hash)
			.push(", security_stamp = ")
			.push_bind(change.security_stamp)
			.push(", attempts = 0");
		push_session_of(
			&mut session,
			change.user_id,
			change.old_security_stamp,
			change.old_token_hash,
			SESSION,
			change.now,
		);
		update_user_and_session(self.pool(), user, session).await
	}

	async fn change_email_in_session(
		&self,
		change: SessionEmailChange<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let user = change_email(&change, "FALSE");
		let session = keep_session(&change);
		update_user_and_session(self.pool(), user, session).await
	}

	async fn confirm_email_in_session(
		&self,
		change: SessionEmailChange<'_, TId>,
		confirmation: &str,
		asked_in: &str,
	) -> Result<bool, sqlx::Error> {
		// No session has one, and PostgreSQL would fail.
		if asked_in.contains('\0') {
			return Ok(false);
		}
		// Before the transaction, so that it holds its locks no longer than needed. By the hash, because
		// on `MySQL` a condition on the ID in the statements below can deadlock with a sign-out. If the
		// session gets a new token in between, nothing is changed, and the user can try again.
		let mut q =
			QueryBuilder::<DB>::new("SELECT token_hash FROM security_tokens WHERE session_id = ");
		q.push_bind(asked_in)
			.push(" AND user_id = ")
			.push_bind(change.user_id.clone())
			.push(" AND purpose = ")
			.push_bind(SESSION.as_str());
		let asking: Option<(String,)> = q.build_query_as().fetch_optional_on(self.pool()).await?;
		let Some((asking,)) = asking else {
			return Ok(false);
		};
		let mut user = change_email(&change, "TRUE");
		// Works once, as in `reset_password`: whoever comes second waits for the user, and then finds
		// another security stamp than the token's.
		user.push(" AND EXISTS (SELECT 1 FROM security_tokens t WHERE ")
			.push(LIVE);
		push_token(
			&mut user,
			confirmation,
			TokenPurpose::EmailChange,
			change.now,
		);
		user.push(")");
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		if user.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		// Changes nothing, but finds the session only if it is live, and waits for a sign-out. Not
		// needed for the session of the request, because the last statement checks that one.
		let mut still_live = update_session::<DB>();
		still_live.push("attempts = t.attempts");
		push_session_of(
			&mut still_live,
			change.user_id,
			change.old_security_stamp,
			&asking,
			SESSION,
			change.now,
		);
		let still_live = (asking != change.old_token_hash).then_some(still_live);
		for mut q in still_live.into_iter().chain([keep_session(&change)]) {
			if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
				drop(tx);
				connection.release();
				return Ok(false);
			}
		}
		tx.commit().await?;
		connection.release();
		Ok(true)
	}

	async fn list_sessions(
		&self,
		user_id: &TId,
		now: i64,
	) -> Result<Vec<SessionInfo>, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT t.session_id, t.authenticated_at, t.auth_methods, t.expires_at, t.created_at, \
			 t.last_used_at FROM user_accounts u, security_tokens t WHERE {LIVE} AND u.id = "
		));
		q.push_bind(user_id.clone());
		push_live(&mut q, SESSION, now);
		push_not_locked(&mut q, now);
		q.push(format!(
			" ORDER BY t.created_at DESC, t.session_id DESC LIMIT {MAX_LISTED_SESSIONS}"
		));
		let sessions: Vec<Details> = q.build_query_as().fetch_all_on(self.pool()).await?;
		Ok(sessions
			.into_iter()
			.map(
				|(id, authenticated_at, methods, expires_at, started_at, last_used_at)| {
					SessionInfo::new(id, authenticated_at, methods.as_deref(), expires_at)
						.with_times(started_at, last_used_at)
				},
			)
			.collect())
	}

	async fn revoke_session_by_id(
		&self,
		user_id: &TId,
		session_id: &str,
	) -> Result<bool, sqlx::Error> {
		// No session has one, and PostgreSQL would fail.
		if session_id.contains('\0') {
			return Ok(false);
		}
		// Deleted by primary key, because another condition can deadlock on `MySQL`. The session can get
		// a new token in between, so look again until it is gone.
		loop {
			let mut q = QueryBuilder::<DB>::new(
				"SELECT token_hash FROM security_tokens WHERE session_id = ",
			);
			q.push_bind(session_id)
				.push(" AND user_id = ")
				.push_bind(user_id.clone())
				.push(" AND purpose = ")
				.push_bind(SESSION.as_str());
			let found: Option<(String,)> =
				q.build_query_as().fetch_optional_on(self.pool()).await?;
			let Some((token_hash,)) = found else {
				return Ok(false);
			};
			if self.revoke_token(&token_hash, SESSION).await? {
				return Ok(true);
			}
		}
	}
}
