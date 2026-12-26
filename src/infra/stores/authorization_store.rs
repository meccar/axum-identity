use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};

use crate::core::abstractions::authorization_store::AuthorizationStore;
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::core::entities::{UserAccount, UserClaim, normalize_role_name};
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;

impl<DB, TId> AuthorizationStore<TId> for BaseStore<DB, UserAccount<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	Self: Repository<UserAccount<TId>, Error = sqlx::Error>,
	UserAccount<TId>: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	UserClaim<TId>: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	for<'r> (String, String): FromRow<'r, DB::Row>,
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
			.fetch_all(self.pool())
			.await?;
		// The database keeps `normalized_name` unique, not `name`. A role that was saved without the
		// right one could share the name of another role, so it grants nothing.
		Ok(rows
			.into_iter()
			.filter(|(name, normalized)| normalize_role_name(name) == *normalized)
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
			.fetch_all(self.pool())
			.await
	}
}
