use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::authorization_store::{AuthorizationStore, AuthorizedSession};
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::session_store::{SessionStore, StoredSession};
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::entities::{UserAccount, UserClaim, normalize_role_name};
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::security_token_store::{LIVE, push_token, push_value};
use crate::infra::stores::session_store::{SESSION, push_not_locked};
use crate::infra::stores::transaction::{QueryAsOn, QueryOn};

/// The first columns of a row of [`BaseStore::find_authorized_session`]: the name and normalized name
/// of a role, or the ID, type and value of a claim. In the row of the session, all are `NULL`.
type Grant<TId> = (
	Option<String>,
	Option<String>,
	Option<TId>,
	Option<String>,
	Option<String>,
);

/// The database keeps `normalized_name` unique, not `name`. A role that was saved without the right
/// one could share the name of another role, so it grants nothing.
fn has_own_name(name: &str, normalized: &str) -> bool {
	normalize_role_name(name) == normalized
}

impl<DB, TId> AuthorizationStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: Repository<UserAccount<TId>, Error = sqlx::Error>,
	UserAccount<TId>: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	UserClaim<TId>: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	for<'q> i64: Encode<'q, DB> + Type<DB>,
	for<'r> (String, String): FromRow<'r, DB::Row>,
	StoredSession<TId>: for<'r> FromRow<'r, DB::Row>,
	Grant<TId>: for<'r> FromRow<'r, DB::Row>,
{
	async fn find_role_names(&self, user_id: &TId) -> Result<Vec<String>, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(
			"SELECT r.name, r.normalized_name FROM roles r, user_roles ur \
			 WHERE r.id = ur.role_id AND r.name IS NOT NULL AND r.normalized_name IS NOT NULL \
			 AND ur.user_id = ",
		);
		let rows: Vec<(String, String)> = q
			.push_bind(user_id.clone())
			.build_query_as()
			.fetch_all_on(self.pool())
			.await?;
		Ok(rows
			.into_iter()
			.filter(|(name, normalized)| has_own_name(name, normalized))
			.map(|(name, _)| name)
			.collect())
	}

	async fn find_claims(&self, user_id: &TId) -> Result<Vec<UserClaim<TId>>, sqlx::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM user_claims WHERE user_id = ",
			UserClaim::<TId>::COLUMNS.join(", ")
		));
		q.push_bind(user_id.clone())
			.build_query_as()
			.fetch_all_on(self.pool())
			.await
	}

	/// One statement, so one round trip, and all of it as of the same moment.
	async fn find_authorized_session(
		&self,
		token_hash: &str,
		now: i64,
	) -> Result<Option<AuthorizedSession<TId>>, sqlx::Error>
	where
		Self: SessionStore<TId>,
	{
		let columns = UserAccount::<TId>::COLUMNS;
		let user = columns.join(", u.");
		// The values are `NULL`, and the names those of the first part.
		let nothing = ", NULL".repeat(columns.len() + 5);
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT NULL AS role_name, NULL AS role_key, NULL AS claim_id, NULL AS claim_type, \
			 NULL AS claim_value, u.{user}, t.session_id, t.authenticated_at, t.auth_methods, \
			 t.idle_expires_at, t.expires_at FROM user_accounts u, security_tokens t WHERE {LIVE}"
		));
		push_token(&mut q, token_hash, SESSION, now);
		push_not_locked(&mut q, now);
		// These need not check the session again: without its row, they count for nothing. A token that
		// has expired but is still stored costs as much as a live one, therefore.
		q.push(format!(
			" UNION ALL SELECT r.name, r.normalized_name, NULL, NULL, NULL{nothing} \
			 FROM security_tokens t, user_roles ur, roles r \
			 WHERE ur.user_id = t.user_id AND r.id = ur.role_id AND r.name IS NOT NULL \
			 AND r.normalized_name IS NOT NULL AND t.token_hash = "
		));
		push_value(&mut q, token_hash);
		q.push(format!(
			" UNION ALL SELECT NULL, NULL, c.id, c.claim_type, c.claim_value{nothing} \
			 FROM security_tokens t, user_claims c WHERE c.user_id = t.user_id AND t.token_hash = "
		));
		push_value(&mut q, token_hash);
		let mut session: Option<StoredSession<TId>> = None;
		let (mut role_names, mut claims) = (Vec::new(), Vec::new());
		for row in q.build().fetch_all_on(self.pool()).await? {
			match Grant::<TId>::from_row(&row)? {
				(Some(name), Some(normalized), ..) => {
					if has_own_name(&name, &normalized) {
						role_names.push(name);
					}
				}
				(_, _, Some(id), claim_type, claim_value) => {
					claims.push((id, claim_type, claim_value));
				}
				_ => session = Some(StoredSession::from_row(&row)?),
			}
		}
		Ok(session.map(|session| {
			let user_id = &session.user.id;
			let claims = claims.into_iter().map(|(id, claim_type, claim_value)| {
				let mut claim = UserClaim::new(id, user_id.clone());
				claim.claim_type = claim_type;
				claim.claim_value = claim_value;
				claim
			});
			AuthorizedSession {
				claims: claims.collect(),
				session,
				role_names,
			}
		}))
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
	use sqlx::Sqlite;
	use sqlx::sqlite::SqlitePoolOptions;

	use crate::core::abstractions::authorization_store::AuthorizationStore;
	use crate::core::abstractions::internal::find_in_three_queries;
	use crate::core::abstractions::repository::Repository;
	use crate::core::entities::UserAccount;
	use crate::infra::stores::user_account_store::SqlUserAccountStore;

	/// A custom store gets the default of the trait. It has to accept and find what ours does.
	#[tokio::test]
	async fn three_queries_find_the_same_as_one() {
		let pool = SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.unwrap();
		crate::migrate(&pool).await.unwrap();
		let store = SqlUserAccountStore::<Sqlite, String>::new(pool.clone());
		for (id, name) in [("a", "alice"), ("b", "bob")] {
			let mut user = UserAccount::<String>::create(name);
			user.id = id.into();
			user.security_stamp = Some("s".into());
			store.create(&user).await.unwrap();
		}
		sqlx::raw_sql(
			"INSERT INTO roles (id, name, normalized_name) \
			 VALUES ('1', 'admin', 'ADMIN'), ('2', 'editor', 'EDITOR'), ('3', 'admin', 'TWIN'); \
			 INSERT INTO user_roles (user_id, role_id) \
			 VALUES ('a', '1'), ('a', '3'), ('b', '2'); \
			 INSERT INTO user_claims (id, user_id, claim_type, claim_value) \
			 VALUES ('1', 'a', 'department', 'it'), ('2', 'b', 'department', NULL); \
			 INSERT INTO security_tokens \
			 (token_hash, user_id, purpose, security_stamp, created_at, expires_at, idle_expires_at) \
			 VALUES ('alice', 'a', 'session', 's', 0, 100, NULL), \
			 ('bob', 'b', 'session', 's', 0, 100, 60), \
			 ('reset', 'a', 'password-reset', 's', 0, 100, NULL), \
			 ('old', 'a', 'session', 'other', 0, 100, NULL)",
		)
		.execute(&pool)
		.await
		.unwrap();
		for (token, now, role) in [
			("alice", 50, Some("admin")),
			("bob", 50, Some("editor")),
			("bob", 60, None),
			("alice", 100, None),
			("reset", 50, None),
			("old", 50, None),
			("unknown", 50, None),
		] {
			let one = store.find_authorized_session(token, now).await.unwrap();
			let three = find_in_three_queries(&store, token, now).await.unwrap();
			assert_eq!(three, one, "{token} {now}");
			let roles = one.map(|found| found.role_names);
			assert_eq!(
				roles,
				role.map(|role| vec![role.to_owned()]),
				"{token} {now}"
			);
		}
		sqlx::raw_sql("UPDATE user_accounts SET lockout_end = 9999999999")
			.execute(&pool)
			.await
			.unwrap();
		assert_eq!(
			store.find_authorized_session("alice", 50).await.unwrap(),
			None
		);
		let three = find_in_three_queries(&store, "alice", 50).await;
		assert_eq!(three.unwrap(), None);
	}
}
