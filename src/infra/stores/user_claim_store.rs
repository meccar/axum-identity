use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, TextColumn, TextLimit};
use crate::core::abstractions::user_claim_store::UserClaimStore;
use crate::core::entities::UserClaim;
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::BaseStore;
use crate::infra::stores::db_id::DbId;
use crate::infra::stores::transaction::{QueryAsOn, QueryOn};

impl<DB, TId> SqlEntity<DB> for UserClaim<TId>
where
	DB: Dialect,
	TId: DbId<DB>,
	for<'q> Option<String>: Encode<'q, DB> + Type<DB>,
{
	const TABLE: &'static str = "user_claims";
	const COLUMNS: &'static [&'static str] = &["id", "user_id", "claim_type", "claim_value"];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>) {
		b.bind("id", self.id.clone())
			.bind("user_id", self.user_id.clone())
			.bind("claim_type", self.claim_type.clone())
			.bind("claim_value", self.claim_value.clone());
	}
	fn texts(&self) -> Vec<TextColumn<'_>> {
		vec![
			("id", Some(self.id.to_string().into()), TextLimit::ID),
			(
				"user_id",
				Some(self.user_id.to_string().into()),
				TextLimit::ID,
			),
			(
				"claim_type",
				self.claim_type.as_deref().map(Into::into),
				TextLimit::NAME,
			),
			(
				"claim_value",
				self.claim_value.as_deref().map(Into::into),
				TextLimit::LONG,
			),
		]
	}
}

/// The SQL store for claims.
pub type SqlUserClaimStore<DB, TId> = BaseStore<DB, UserClaim<TId>>;

impl<DB, TId> UserClaimStore<TId> for BaseStore<DB, UserClaim<TId>>
where
	DB: Dialect,
	TId: DbId<DB>,
	UserClaim<TId>: Entity<Id = TId> + SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'q> &'q str: Encode<'q, DB> + Type<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	async fn add_claim(&self, claim: &UserClaim<TId>) -> Result<(), Self::Error> {
		<Self as crate::core::abstractions::repository::Repository<UserClaim<TId>>>::create(
			self, claim,
		)
		.await
	}

	async fn get_claims(&self, user_id: &TId) -> Result<Vec<UserClaim<TId>>, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE user_id = ",
			UserClaim::<TId>::COLUMNS.join(", "),
			UserClaim::<TId>::TABLE
		));
		q.push_bind(user_id.clone())
			.build_query_as::<UserClaim<TId>>()
			.fetch_all_on(self.pool())
			.await
	}

	async fn remove_claim(&self, user_id: &TId, claim_id: &TId) -> Result<bool, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_claims WHERE id = ");
		q.push_bind(claim_id.clone())
			.push(" AND user_id = ")
			.push_bind(user_id.clone());
		let result = q.build().execute_on(self.pool()).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn remove_claims(&self, user_id: &TId) -> Result<usize, Self::Error> {
		let mut q = sqlx::QueryBuilder::<DB>::new("DELETE FROM user_claims WHERE user_id = ");
		let result = q
			.push_bind(user_id.clone())
			.build()
			.execute_on(self.pool())
			.await?;
		usize::try_from(result.rows_affected())
			.map_err(|error| sqlx::Error::Protocol(error.to_string()))
	}
}
