use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};
use std::marker::PhantomData;

use crate::core::abstractions::internal::{Page, PageRequest};
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::{Entity, Repository};
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::SqlEntity;
use crate::infra::helpers::sql_entity::{ColumnBinder, quote_list};
use crate::infra::stores::db_id::DbId;

/// Maximum bound parameters per statement, so large batches are split into chunks.
fn max_bind_params<DB: Database>() -> usize {
	match DB::NAME {
		"SQLite" => 32_766, // SQLite >= 3.32; older builds allow only 999
		_ => 65_535,        // PostgreSQL and MySQL
	}
}

/// SQL appended after `INSERT ... VALUES (...)` to turn it into an upsert.
/// `conflict` identifies the existing row, `update` lists the columns to overwrite.
fn upsert_clause<DB: Dialect>(conflict: &[&str], update: &[&str]) -> Result<String, sqlx::Error> {
	match DB::NAME {
		// ON CONFLICT ("email") DO UPDATE SET "name" = EXCLUDED."name", ...
		"PostgreSQL" | "SQLite" => {
			let target = quote_list::<DB>(conflict);
			if update.is_empty() {
				return Ok(format!(" ON CONFLICT ({target}) DO NOTHING"));
			}
			let sets = update
				.iter()
				.map(|c| {
					let q = DB::quote(c);
					format!("{q} = EXCLUDED.{q}")
				})
				.collect::<Vec<_>>()
				.join(", ");
			Ok(format!(" ON CONFLICT ({target}) DO UPDATE SET {sets}"))
		}
		// MySQL has no conflict target: it reacts to ANY unique-key violation.
		"MySQL" => {
			let assignments = if let Some(first) = update.first().or(conflict.first()) {
				if update.is_empty() {
					let q = DB::quote(first); // nothing to change; keeps the SQL valid
					format!("{q} = {q}")
				} else {
					update
						.iter()
						.map(|c| {
							let q = DB::quote(c);
							format!("{q} = VALUES({q})")
						})
						.collect::<Vec<_>>()
						.join(", ")
				}
			} else {
				return Err(sqlx::Error::Protocol(
					"upsert needs at least one column".into(),
				));
			};
			Ok(format!(" ON DUPLICATE KEY UPDATE {assignments}"))
		}
		other => Err(sqlx::Error::Protocol(format!(
			"upsert is not supported for {other}"
		))),
	}
}

/// Returns the column if the entity really has it.
fn checked_column<DB: Dialect, E: SqlEntity<DB>>(column: &str) -> Result<&str, sqlx::Error> {
	if E::COLUMNS.contains(&column) {
		Ok(column)
	} else {
		Err(sqlx::Error::ColumnNotFound(column.to_owned()))
	}
}

#[derive(Debug)]
pub struct BaseStore<DB: Dialect, E> {
	pool: Pool<DB>,
	_entity: PhantomData<fn() -> E>,
}

impl<DB: Dialect, E> Clone for BaseStore<DB, E> {
	fn clone(&self) -> Self {
		Self {
			pool: self.pool.clone(),
			_entity: PhantomData,
		}
	}
}

impl<DB: Dialect, E> BaseStore<DB, E> {
	#[must_use]
	pub fn new(pool: Pool<DB>) -> Self {
		Self {
			pool,
			_entity: PhantomData,
		}
	}

	#[must_use]
	pub fn pool(&self) -> &Pool<DB> {
		&self.pool
	}
}

impl<DB, E> BaseStore<DB, E>
where
	DB: Dialect,
	E: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
{
	pub(crate) async fn find_one_by<'a, T>(
		&self,
		column: &str,
		value: T,
	) -> Result<Option<E>, sqlx::Error>
	where
		T: 'a + Encode<'a, DB> + Type<DB>,
	{
		let column = checked_column::<DB, E>(column)?;
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE {} = ",
			quote_list::<DB>(E::COLUMNS),
			DB::quote(E::TABLE),
			DB::quote(column),
		));
		q.push_bind(value)
			.build_query_as::<E>()
			.fetch_optional(&self.pool)
			.await
	}
}

impl<DB, E> BaseStore<DB, E>
where
	DB: Dialect,
	E: SqlEntity<DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	/// Multi-row INSERT in chunks, inside one transaction. `suffix` is appended to
	/// each statement ("" for a plain create, the upsert clause for an upsert).
	async fn insert_many(&self, entities: &[E], suffix: &str) -> Result<u64, sqlx::Error> {
		if entities.is_empty() {
			return Ok(0); // INSERT with no VALUES rows is invalid SQL
		}
		// Every row binds one parameter per column.
		let rows_per_chunk = (max_bind_params::<DB>() / E::COLUMNS.len().max(1)).max(1);

		let mut tx = self.pool.begin().await?;
		let mut affected = 0;
		for chunk in entities.chunks(rows_per_chunk) {
			let mut q = QueryBuilder::<DB>::new(format!(
				"INSERT INTO {} ({}) VALUES ",
				DB::quote(E::TABLE),
				quote_list::<DB>(E::COLUMNS),
			));
			for (i, entity) in chunk.iter().enumerate() {
				if i > 0 {
					q.push(", ");
				}
				q.push("(");
				entity.bind_columns(&mut ColumnBinder::insert(&mut q));
				q.push(")");
			}
			q.push(suffix);
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		Ok(affected)
	}
}

impl<DB, E> Repository<E> for BaseStore<DB, E>
where
	DB: Dialect,
	E: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	<E as Entity>::Id: DbId<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	type Error = sqlx::Error;

	async fn find_by_id(&self, id: &<E as Entity>::Id) -> Result<Option<E>, Self::Error> {
		self.find_one_by(E::ID_COLUMN, id.clone()).await
	}

	async fn create(&self, entity: &E) -> Result<(), Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"INSERT INTO {} ({}) VALUES (",
			DB::quote(E::TABLE),
			quote_list::<DB>(E::COLUMNS),
		));
		entity.bind_columns(&mut ColumnBinder::insert(&mut q));
		q.push(")").build().execute(&self.pool).await?;
		Ok(())
	}

	async fn update(&self, entity: &E) -> Result<(), Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!("UPDATE {} SET ", DB::quote(E::TABLE)));
		entity.bind_columns(&mut ColumnBinder::update(&mut q, E::ID_COLUMN));
		q.push(format!(" WHERE {} = ", DB::quote(E::ID_COLUMN)))
			.push_bind(entity.id().clone())
			.build()
			.execute(&self.pool)
			.await?;
		Ok(())
	}

	async fn delete(&self, id: &<E as Entity>::Id) -> Result<bool, Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"DELETE FROM {} WHERE {} = ",
			DB::quote(E::TABLE),
			DB::quote(E::ID_COLUMN),
		));
		let result = q.push_bind(id.clone()).build().execute(&self.pool).await?;
		Ok(result.rows_affected() > 0)
	}

	async fn bulk_create(&self, entities: &[E]) -> Result<u64, Self::Error> {
		self.insert_many(entities, "").await
	}

	async fn bulk_upsert(
		&self,
		entities: &[E],
		conflict_columns: &[&str],
	) -> Result<u64, Self::Error> {
		if conflict_columns.is_empty() {
			return Err(sqlx::Error::Protocol(
				"bulk_upsert needs at least one conflict column".into(),
			));
		}
		for column in conflict_columns {
			checked_column::<DB, E>(column)?;
		}
		// Overwrite everything except the primary key and the conflict columns.
		let update_columns: Vec<&str> = E::COLUMNS
			.iter()
			.copied()
			.filter(|c| *c != E::ID_COLUMN && !conflict_columns.contains(c))
			.collect();
		let clause = upsert_clause::<DB>(conflict_columns, &update_columns)?;
		self.insert_many(entities, &clause).await
	}

	async fn bulk_update(&self, entities: &[E]) -> Result<u64, Self::Error> {
		if entities.is_empty() {
			return Ok(0);
		}
		let mut tx = self.pool.begin().await?;
		let mut affected = 0;
		for entity in entities {
			let mut q = QueryBuilder::<DB>::new(format!("UPDATE {} SET ", DB::quote(E::TABLE)));
			entity.bind_columns(&mut ColumnBinder::update(&mut q, E::ID_COLUMN));
			q.push(format!(" WHERE {} = ", DB::quote(E::ID_COLUMN)))
				.push_bind(entity.id().clone());
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		Ok(affected)
	}

	async fn bulk_delete(&self, ids: &[<E as Entity>::Id]) -> Result<u64, Self::Error> {
		if ids.is_empty() {
			return Ok(0); // "IN ()" is invalid SQL
		}
		let mut tx = self.pool.begin().await?;
		let mut affected = 0;
		for chunk in ids.chunks(max_bind_params::<DB>()) {
			let mut q = QueryBuilder::<DB>::new(format!(
				"DELETE FROM {} WHERE {} IN (",
				DB::quote(E::TABLE),
				DB::quote(E::ID_COLUMN),
			));
			let mut separated = q.separated(", ");
			for id in chunk {
				separated.push_bind(id.clone());
			}
			q.push(")");
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		Ok(affected)
	}

	async fn find_page(&self, request: &PageRequest) -> Result<Page<E>, Self::Error> {
		let (order_column, descending) = match request.order() {
			Some((column, descending)) => (checked_column::<DB, E>(column)?, descending),
			None => (E::ID_COLUMN, false),
		};
		let direction = if descending { "DESC" } else { "ASC" };

		let (total,): (i64,) =
			QueryBuilder::<DB>::new(format!("SELECT COUNT(*) FROM {}", DB::quote(E::TABLE)))
				.build_query_as::<(i64,)>()
				.fetch_one(&self.pool)
				.await?;

		// Tie-break on the id so pages never overlap when the sort column has duplicates.
		let tie_break = if order_column == E::ID_COLUMN {
			String::new()
		} else {
			format!(", {} ASC", DB::quote(E::ID_COLUMN))
		};
		// LIMIT/OFFSET are u64 values, so formatting them into the SQL cannot inject anything.
		let items = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} ORDER BY {} {direction}{tie_break} LIMIT {} OFFSET {}",
			quote_list::<DB>(E::COLUMNS),
			DB::quote(E::TABLE),
			DB::quote(order_column),
			request.per_page(),
			request.offset(),
		))
		.build_query_as::<E>()
		.fetch_all(&self.pool)
		.await?;

		Ok(Page::new(items, u64::try_from(total).unwrap_or(0), request))
	}
}
