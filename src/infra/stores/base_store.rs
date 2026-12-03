use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};
use std::marker::PhantomData;

use crate::core::abstractions::repository::{Entity, Repository};
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::infra::helpers::sql_entity::ColumnBinder;
use crate::infra::stores::db_id::DbId;

#[derive(Debug)]
pub struct BaseStore<DB: Database, E> {
	pool: Pool<DB>,
	_entity: PhantomData<fn() -> E>,
}

impl<DB: Database, E> Clone for BaseStore<DB, E> {
	fn clone(&self) -> Self {
		Self {
			pool: self.pool.clone(),
			_entity: PhantomData,
		}
	}
}

impl<DB: Database, E> BaseStore<DB, E> {
	pub fn new(pool: Pool<DB>) -> Self {
		Self {
			pool,
			_entity: PhantomData,
		}
	}

	pub fn pool(&self) -> &Pool<DB> {
		&self.pool
	}
}

impl<DB, E> BaseStore<DB, E>
where
	DB: Database,
	E: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
{
	pub async fn find_one_by<'a, T>(&self, column: &str, value: T) -> Result<Option<E>, sqlx::Error>
	where
		T: 'a + Encode<'a, DB> + Type<DB>,
	{
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE {} = ",
			E::COLUMNS.join(", "),
			E::TABLE,
			column
		));
		q.push_bind(value)
			.build_query_as::<E>()
			.fetch_optional(&self.pool)
			.await
	}
}

impl<DB, E> Repository<E> for BaseStore<DB, E>
where
	DB: Database,
	E: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	<E as Entity>::Id: DbId<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	type Error = sqlx::Error;

	async fn find_by_id(&self, id: &<E as Entity>::Id) -> Result<Option<E>, Self::Error> {
		self.find_one_by(E::ID_COLUMN, id.clone()).await
	}

	async fn create(&self, entity: &E) -> Result<(), Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"INSERT INTO {} ({}) VALUES (",
			E::TABLE,
			E::COLUMNS.join(", ")
		));
		entity.bind_columns(&mut ColumnBinder::insert(&mut q));
		q.push(")").build().execute(&self.pool).await?;
		Ok(())
	}

	async fn update(&self, entity: &E) -> Result<(), Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!("UPDATE {} SET ", E::TABLE));
		entity.bind_columns(&mut ColumnBinder::update(&mut q, E::ID_COLUMN));
		q.push(format!(" WHERE {} = ", E::ID_COLUMN))
			.push_bind(entity.id().clone())
			.build()
			.execute(&self.pool)
			.await?;
		Ok(())
	}

	async fn delete(&self, id: &<E as Entity>::Id) -> Result<bool, Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"DELETE FROM {} WHERE {} = ",
			E::TABLE,
			E::ID_COLUMN
		));
		let result = q.push_bind(id.clone()).build().execute(&self.pool).await?;
		Ok(result.rows_affected() > 0)
	}
}
