use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::session_store::{NewSession, SessionStore, StoredSession};
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::abstractions::two_factor_store::{
	AcceptedCode, AuthenticatorConfirmation, ChallengeCompletion, CodeLimits, NewRecoveryCodes,
	PendingSecret, SessionChange, StoredAuthenticator, TwoFactorRemoval, TwoFactorStore,
};
use crate::core::entities::UserAccount;
use crate::core::security_token::TokenPurpose;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::security_token_store::push_token;
use crate::infra::stores::session_store::{
	insert_session, push_current_user, push_session_of, select_session, update_session,
	update_user_and_session,
};
use crate::infra::stores::transaction::{QueryAsOn, QueryOn, TransactionConnection};

const CHALLENGE: TokenPurpose = TokenPurpose::TwoFactor;

/// Changes nothing, but waits for a change that is being committed, and locks the user until the
/// end of the transaction.
fn lock_user<'a, DB, TId>(user_id: &TId, security_stamp: &'a str, now: i64) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	let mut q = QueryBuilder::new(
		"UPDATE user_accounts AS u SET access_failed_count = access_failed_count",
	);
	push_current_user(&mut q, user_id, security_stamp, now);
	q
}

/// Gives a session a new token, the new security stamp and other methods. The time of the sign-in
/// stays: no password was checked, and a thief could otherwise keep a session fresh with codes alone.
fn change_session<'a, DB, TId>(
	user_id: &TId,
	old_security_stamp: &'a str,
	security_stamp: &'a str,
	session: SessionChange<'a>,
	now: i64,
) -> QueryBuilder<DB>
where
	DB: Dialect,
	TId: DbId<DB>,
	&'a str: Encode<'a, DB> + Type<DB>,
	i64: Encode<'a, DB> + Type<DB>,
{
	let mut q = update_session::<DB>();
	q.push("token_hash = ")
		.push_bind(session.new_token_hash)
		.push(", security_stamp = ")
		.push_bind(security_stamp)
		.push(", auth_methods = ")
		.push_bind(session.auth_methods)
		.push(", attempts = 0");
	push_session_of(
		&mut q,
		user_id,
		old_security_stamp,
		session.old_token_hash,
		TokenPurpose::Session,
		now,
	);
	q
}

/// Replaces the recovery codes. The caller has locked the user.
async fn replace_codes<DB, TId>(
	connection: &mut <DB as Database>::Connection,
	user_id: &TId,
	code_hashes: &[String],
	now: i64,
) -> Result<(), sqlx::Error>
where
	DB: Dialect,
	TId: DbId<DB>,
	(String,): for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
{
	// One by one, by the whole key. On `MySQL`, a range or a row that is not there locks the gap, and
	// two users who both wait to insert into one gap deadlock.
	let mut q =
		QueryBuilder::<DB>::new("SELECT code_hash FROM user_recovery_codes WHERE user_id = ");
	q.push_bind(user_id.clone());
	let old: Vec<(String,)> = q.build_query_as().fetch_all(&mut *connection).await?;
	for (code_hash,) in &old {
		let mut q = QueryBuilder::<DB>::new("DELETE FROM user_recovery_codes WHERE user_id = ");
		q.push_bind(user_id.clone())
			.push(" AND code_hash = ")
			.push_bind(code_hash.as_str());
		q.build().execute(&mut *connection).await?;
	}
	for code_hash in code_hashes {
		let mut q = QueryBuilder::<DB>::new(
			"INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (",
		);
		q.push_bind(user_id.clone())
			.push(", ")
			.push_bind(code_hash.as_str())
			.push(", ")
			.push_bind(now)
			.push(")");
		q.build().execute(&mut *connection).await?;
	}
	Ok(())
}

impl<DB, TId> TwoFactorStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: SessionStore<TId, Error = sqlx::Error>,
	UserAccount<TId>: SqlEntity<DB>,
	StoredSession<TId>: for<'r> FromRow<'r, DB::Row>,
	StoredAuthenticator: for<'r> FromRow<'r, DB::Row>,
	(i64,): for<'r> FromRow<'r, DB::Row>,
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
	async fn issue_challenge(&self, challenge: NewSession<'_, TId>) -> Result<bool, sqlx::Error> {
		let mut q = insert_session::<DB, TId>(&challenge, CHALLENGE);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn find_challenge(
		&self,
		token_hash: &str,
		now: i64,
	) -> Result<Option<StoredSession<TId>>, sqlx::Error> {
		let mut q = select_session::<DB, TId>(token_hash, CHALLENGE, now);
		q.build_query_as().fetch_optional_on(self.pool()).await
	}

	async fn count_challenge_attempt(
		&self,
		token_hash: &str,
		now: i64,
		max_attempts: i32,
	) -> Result<bool, sqlx::Error> {
		let mut q = update_session::<DB>();
		q.push("attempts = t.attempts + 1 WHERE t.attempts < ")
			.push_bind(max_attempts);
		push_token(&mut q, token_hash, CHALLENGE, now);
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn complete_challenge(
		&self,
		completion: ChallengeCompletion<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let mut user = QueryBuilder::<DB>::new(
			"UPDATE user_accounts AS u SET access_failed_count = \
			 CASE WHEN u.auto_lockout_end IS NULL OR u.auto_lockout_end <= ",
		);
		user.push_bind(completion.now)
			.push(" THEN 0 ELSE u.access_failed_count END");
		push_current_user(
			&mut user,
			completion.user_id,
			completion.security_stamp,
			completion.now,
		);
		let mut session = update_session::<DB>();
		session
			.push("token_hash = ")
			.push_bind(completion.session_hash)
			.push(", purpose = ")
			.push_bind(TokenPurpose::Session.as_str())
			.push(", auth_methods = ")
			.push_bind(completion.auth_methods)
			.push(", created_at = ")
			.push_bind(completion.now)
			.push(", authenticated_at = ")
			.push_bind(completion.now)
			.push(", expires_at = ")
			.push_bind(completion.expires_at)
			.push(", idle_expires_at = ")
			.push_bind(completion.idle_expires_at)
			.push(", attempts = 0");
		push_session_of(
			&mut session,
			completion.user_id,
			completion.security_stamp,
			completion.challenge_hash,
			CHALLENGE,
			completion.now,
		);
		update_user_and_session(self.pool(), user, session).await
	}

	async fn find_authenticator(
		&self,
		user_id: &TId,
	) -> Result<Option<StoredAuthenticator>, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(
			"SELECT secret, pending_secret, pending_expires_at, last_used_step, failed_count, \
			 previous_failures, window_failures, retry_after FROM user_totp WHERE user_id = ",
		);
		q.push_bind(user_id.clone());
		q.build_query_as().fetch_optional_on(self.pool()).await
	}

	async fn set_pending_secret(
		&self,
		pending: PendingSecret<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		let mut q = lock_user::<DB, TId>(pending.user_id, pending.security_stamp, pending.now);
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		// Nobody else can insert or delete it meanwhile, because the user is locked. Not an `UPDATE`
		// to find out: see `replace_codes`.
		let mut q = QueryBuilder::<DB>::new("SELECT COUNT(*) FROM user_totp WHERE user_id = ");
		q.push_bind(pending.user_id.clone());
		let (count,): (i64,) = q.build_query_as().fetch_one(&mut *tx).await?;
		if count > 0 {
			let mut q = QueryBuilder::<DB>::new("UPDATE user_totp SET pending_secret = ");
			q.push_bind(pending.secret)
				.push(", pending_expires_at = ")
				.push_bind(pending.expires_at)
				.push(" WHERE user_id = ")
				.push_bind(pending.user_id.clone());
			q.build().execute(&mut *tx).await?;
		} else {
			let mut q = QueryBuilder::<DB>::new(
				"INSERT INTO user_totp (user_id, pending_secret, pending_expires_at) VALUES (",
			);
			q.push_bind(pending.user_id.clone())
				.push(", ")
				.push_bind(pending.secret)
				.push(", ")
				.push_bind(pending.expires_at)
				.push(")");
			q.build().execute(&mut *tx).await?;
		}
		tx.commit().await?;
		connection.release();
		Ok(true)
	}

	async fn confirm_authenticator(
		&self,
		confirmation: AuthenticatorConfirmation<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let (user_id, now) = (confirmation.user_id, confirmation.now);
		// Dropping the transaction without a commit undoes it.
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		let mut user = QueryBuilder::<DB>::new(
			"UPDATE user_accounts AS u SET two_factor_enabled = TRUE, security_stamp = ",
		);
		user.push_bind(confirmation.security_stamp)
			.push(", concurrency_stamp = ")
			.push_bind(confirmation.concurrency_stamp);
		push_current_user(&mut user, user_id, confirmation.old_security_stamp, now);
		let mut secret = QueryBuilder::<DB>::new(
			"UPDATE user_totp SET secret = pending_secret, confirmed_at = ",
		);
		secret
			.push_bind(now)
			.push(", last_used_step = ")
			.push_bind(confirmation.step)
			.push(
				", failed_count = 0, previous_failures = 0, window_failures = 0, \
				 window_start = NULL, retry_after = NULL WHERE user_id = ",
			)
			.push_bind(user_id.clone())
			.push(" AND pending_secret = ")
			.push_bind(confirmation.pending_secret)
			.push(" AND pending_expires_at > ")
			.push_bind(now);
		// Apart from the statement above, because `MySQL` assigns from left to right.
		let mut done = QueryBuilder::<DB>::new(
			"UPDATE user_totp SET pending_secret = NULL, pending_expires_at = NULL WHERE user_id = ",
		);
		done.push_bind(user_id.clone());
		let mut session = change_session::<DB, TId>(
			user_id,
			confirmation.old_security_stamp,
			confirmation.security_stamp,
			confirmation.session,
			now,
		);
		for q in [&mut user, &mut secret, &mut done, &mut session] {
			if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
				drop(tx);
				connection.release();
				return Ok(false);
			}
		}
		replace_codes::<DB, TId>(&mut tx, user_id, confirmation.recovery_code_hashes, now).await?;
		tx.commit().await?;
		connection.release();
		Ok(true)
	}

	async fn count_code_attempt(
		&self,
		user_id: &TId,
		now: i64,
		limits: CodeLimits,
	) -> Result<bool, sqlx::Error> {
		// `MySQL` assigns from left to right and uses new values at once, so each column is read
		// before it is written.
		let since = now.saturating_sub(limits.window_secs);
		let mut q = QueryBuilder::<DB>::new(
			"UPDATE user_totp SET previous_failures = CASE WHEN window_start IS NULL OR window_start <= ",
		);
		q.push_bind(since.saturating_sub(limits.window_secs))
			.push(" THEN 0 WHEN window_start <= ")
			.push_bind(since)
			.push(" THEN window_failures ELSE previous_failures END, window_failures = ")
			.push("CASE WHEN window_start IS NULL OR window_start <= ")
			.push_bind(since)
			.push(" THEN 1 ELSE window_failures + 1 END, window_start = ")
			.push("CASE WHEN window_start IS NULL OR window_start <= ")
			.push_bind(since)
			.push(" THEN ")
			.push_bind(now)
			.push(" ELSE window_start END, retry_after = CASE WHEN (failed_count + 1) % ")
			.push_bind(limits.pause_after)
			.push(" = 0 THEN ")
			.push_bind(now.saturating_add(limits.pause_secs))
			.push(" ELSE NULL END, failed_count = failed_count + 1 WHERE user_id = ")
			.push_bind(user_id.clone())
			.push(" AND secret IS NOT NULL AND failed_count < ")
			.push_bind(limits.max_failures)
			.push(" AND previous_failures + window_failures < ")
			.push_bind(limits.max_failures)
			.push(" AND (retry_after IS NULL OR retry_after <= ")
			.push_bind(now)
			.push(")");
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn accept_code(&self, code: AcceptedCode<'_, TId>) -> Result<bool, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new("UPDATE user_totp SET last_used_step = ");
		q.push_bind(code.step)
			.push(", secret = ")
			.push_bind(code.new_secret)
			.push(
				", failed_count = 0, retry_after = NULL, window_failures = \
				 CASE WHEN window_failures > 0 THEN window_failures - 1 ELSE 0 END WHERE user_id = ",
			)
			.push_bind(code.user_id.clone())
			.push(" AND secret = ")
			.push_bind(code.secret)
			.push(" AND (last_used_step IS NULL OR last_used_step < ")
			.push_bind(code.step)
			.push(")");
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn use_recovery_code(
		&self,
		user_id: &TId,
		code_hash: &str,
		now: i64,
	) -> Result<bool, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new("UPDATE user_recovery_codes SET used_at = ");
		q.push_bind(now)
			.push(" WHERE user_id = ")
			.push_bind(user_id.clone())
			.push(" AND code_hash = ")
			.push_bind(code_hash)
			.push(" AND used_at IS NULL");
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn count_recovery_codes(&self, user_id: &TId) -> Result<i64, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(
			"SELECT COUNT(*) FROM user_recovery_codes WHERE used_at IS NULL AND user_id = ",
		);
		q.push_bind(user_id.clone());
		let (count,): (i64,) = q.build_query_as().fetch_one_on(self.pool()).await?;
		Ok(count)
	}

	async fn replace_recovery_codes(
		&self,
		codes: NewRecoveryCodes<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		let mut q = lock_user::<DB, TId>(codes.user_id, codes.security_stamp, codes.now);
		q.push(
			" AND u.two_factor_enabled = TRUE \
			 AND EXISTS (SELECT 1 FROM user_totp a WHERE a.secret IS NOT NULL AND a.user_id = u.id)",
		);
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		replace_codes::<DB, TId>(&mut tx, codes.user_id, codes.code_hashes, codes.now).await?;
		tx.commit().await?;
		connection.release();
		Ok(true)
	}

	async fn remove_two_factor(
		&self,
		removal: TwoFactorRemoval<'_, TId>,
	) -> Result<bool, sqlx::Error> {
		let (user_id, now) = (removal.user_id, removal.now);
		let mut connection = TransactionConnection::acquire(self.pool()).await?;
		let mut tx = connection.begin().await?;
		let mut q = QueryBuilder::<DB>::new(
			"UPDATE user_accounts AS u SET two_factor_enabled = FALSE, security_stamp = ",
		);
		q.push_bind(removal.security_stamp)
			.push(", concurrency_stamp = ")
			.push_bind(removal.concurrency_stamp);
		if removal.session.is_some() {
			push_current_user(&mut q, user_id, removal.old_security_stamp, now);
		} else {
			q.push(" WHERE u.id = ")
				.push_bind(user_id.clone())
				.push(" AND u.security_stamp = ")
				.push_bind(removal.old_security_stamp);
		}
		if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
			drop(tx);
			connection.release();
			return Ok(false);
		}
		let mut q = QueryBuilder::<DB>::new("DELETE FROM user_totp WHERE user_id = ");
		q.push_bind(user_id.clone());
		q.build().execute(&mut *tx).await?;
		if let Some(session) = removal.session {
			let mut q = change_session::<DB, TId>(
				user_id,
				removal.old_security_stamp,
				removal.security_stamp,
				session,
				now,
			);
			if q.build().execute(&mut *tx).await?.rows_affected() == 0 {
				drop(tx);
				connection.release();
				return Ok(false);
			}
		}
		replace_codes::<DB, TId>(&mut tx, user_id, &[], now).await?;
		tx.commit().await?;
		connection.release();
		Ok(true)
	}
}
