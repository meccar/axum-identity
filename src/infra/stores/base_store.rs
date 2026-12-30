use sqlx::error::{DatabaseError, ErrorKind};
use sqlx::{Database, Encode, Executor, FromRow, IntoArguments, Pool, QueryBuilder, Type};
use std::collections::HashSet;
use std::marker::PhantomData;

use crate::core::abstractions::internal::{Page, PageRequest};
use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::{Entity, Repository};
use crate::core::abstractions::rows_affected::RowsAffected;
use crate::core::abstractions::sql_entity::{SqlEntity, SqlKey};
use crate::infra::helpers::sql_entity::{ColumnBinder, push_key, quote_list};
use crate::infra::stores::transaction::{QueryAsOn, QueryOn, TransactionConnection};

/// Maximum bound parameters per statement, so large batches are split into chunks.
fn max_bind_params<DB: Database>() -> usize {
	match DB::NAME {
		"SQLite" => 32_766, // SQLite >= 3.32; older builds allow only 999
		_ => 65_535,        // PostgreSQL and MySQL
	}
}

/// Rows written by one statement. With the longest text allowed, about 65 KB a row, this stays under
/// 16 MB. `MySQL` accepts 64 MB by default and `MariaDB` 16 MB, and both close the connection on more.
const MAX_ROWS_PER_STATEMENT: usize = 200;

/// Rows named by key in one statement. `SQLite` allows an expression to be 1000 levels deep, and
/// each `OR` adds one.
const MAX_KEYS_PER_STATEMENT: usize = 500;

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
		// MySQL has no conflict target: it reacts to ANY unique key and would overwrite whatever row
		// it finds. The first assignment changes nothing, but fails if that row does not have the
		// conflict columns of the new one. `VALUES()` is deprecated, but MariaDB has nothing else.
		"MySQL" => {
			let Some(first) = conflict.first().map(|c| DB::quote(c)) else {
				return Err(sqlx::Error::Protocol(
					"upsert needs at least one conflict column".into(),
				));
			};
			let same = conflict
				.iter()
				.map(|c| {
					let q = DB::quote(c);
					format!("{q} = VALUES({q})")
				})
				.collect::<Vec<_>>()
				.join(" AND ");
			let guard = format!("{first} = IF({same}, {first}, (SELECT 1 UNION ALL SELECT 2))");
			let assignments: Vec<_> = std::iter::once(guard)
				.chain(update.iter().map(|c| {
					let q = DB::quote(c);
					format!("{q} = VALUES({q})")
				}))
				.collect();
			Ok(format!(
				" ON DUPLICATE KEY UPDATE {}",
				assignments.join(", ")
			))
		}
		other => Err(sqlx::Error::Protocol(format!(
			"upsert is not supported for {other}"
		))),
	}
}

/// The failure of an upsert that found its row through another unique key.
#[derive(Debug, thiserror::Error)]
#[error("a row collides with an existing one through a unique key that is not in conflict_columns")]
struct UpsertCollision;

impl DatabaseError for UpsertCollision {
	fn message(&self) -> &'static str {
		"a row collides with an existing one through a unique key that is not in conflict_columns"
	}

	fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
		self
	}

	fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
		self
	}

	fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
		self
	}

	fn kind(&self) -> ErrorKind {
		ErrorKind::UniqueViolation
	}
}

/// Turns the failure provoked by the `MySQL` clause into the unique violation that the other
/// databases report.
fn upsert_error<DB: Database>(error: sqlx::Error) -> sqlx::Error {
	const SUBQUERY_RETURNS_SEVERAL_ROWS: &str = "21000";
	let provoked = DB::NAME == "MySQL"
		&& error
			.as_database_error()
			.and_then(DatabaseError::code)
			.is_some_and(|code| code == SUBQUERY_RETURNS_SEVERAL_ROWS);
	if provoked {
		sqlx::Error::Database(Box::new(UpsertCollision))
	} else {
		error
	}
}

/// Multi-row `INSERT`, followed by `suffix`.
fn insert_statement<DB: Dialect, E: SqlEntity<DB>>(rows: &[E], suffix: &str) -> QueryBuilder<DB> {
	let mut q = QueryBuilder::<DB>::new(format!(
		"INSERT INTO {} ({}) VALUES ",
		DB::quote(E::TABLE),
		quote_list::<DB>(E::COLUMNS),
	));
	for (i, row) in rows.iter().enumerate() {
		q.push(if i > 0 { ", (" } else { "(" });
		row.bind_columns(&mut ColumnBinder::insert(&mut q));
		q.push(")");
	}
	q.push(suffix);
	q
}

/// `UPDATE` of every column outside the key, for the row with the entity's key.
fn update_statement<DB, E>(entity: &E) -> Result<QueryBuilder<DB>, sqlx::Error>
where
	DB: Dialect,
	E: SqlEntity<DB>,
	<E as Entity>::Id: SqlKey<DB>,
{
	let mut q = QueryBuilder::<DB>::new(format!("UPDATE {} SET ", DB::quote(E::TABLE)));
	if E::COLUMNS.iter().all(|c| E::KEY_COLUMNS.contains(c)) {
		// Nothing can change. The statement still tells whether the row exists.
		if let Some(column) = E::KEY_COLUMNS.first().map(|c| DB::quote(c)) {
			q.push(format!("{column} = {column}"));
		}
	} else {
		// Not `ID_COLUMN`: with a composite key, `id` may be an ordinary column.
		let first = E::KEY_COLUMNS.first().copied().unwrap_or(E::ID_COLUMN);
		let mut binder = ColumnBinder::update_except(&mut q, first, E::KEY_COLUMNS);
		entity.bind_columns(&mut binder);
	}
	q.push(" WHERE ");
	push_key(&mut q, E::KEY_COLUMNS, &entity.id())?;
	Ok(q)
}

/// Returns the column if the entity really has it.
fn checked_column<DB: Dialect, E: SqlEntity<DB>>(column: &str) -> Result<&str, sqlx::Error> {
	if E::COLUMNS.contains(&column) {
		Ok(column)
	} else {
		Err(sqlx::Error::ColumnNotFound(column.to_owned()))
	}
}

/// Refuses text that not every database would store as it is. The error names the column only,
/// because the text can be secret.
pub(crate) fn check_texts<DB: Dialect, E: SqlEntity<DB>>(
	entities: &[E],
) -> Result<(), sqlx::Error> {
	for (column, text, limit) in entities.iter().flat_map(E::texts) {
		let Some(text) = text else { continue };
		let problem = if !limit.allows(&text) {
			"is too long"
		} else if text.contains('\0') {
			"contains a null character"
		} else {
			continue;
		};
		return Err(sqlx::Error::InvalidArgument(format!(
			"{column} of {} {problem}",
			E::TABLE
		)));
	}
	Ok(())
}

/// Refuses a batch in which two entities have the same `key`. The databases would disagree: some
/// keep the last one, some fail, and only if both are in the same statement.
fn check_distinct<DB: Dialect, E: SqlEntity<DB>>(
	entities: &[E],
	key: &[&str],
) -> Result<(), sqlx::Error> {
	let mut seen = HashSet::new();
	for entity in entities {
		let mut texts = entity.texts();
		texts.retain(|(column, ..)| key.contains(column));
		// `NULL` equals nothing.
		let values: Option<Vec<_>> = texts.into_iter().map(|(_, text, _)| text).collect();
		let Some(values) = values.filter(|values| values.len() == key.len()) else {
			continue;
		};
		if !seen.insert(values) {
			return Err(sqlx::Error::InvalidArgument(format!(
				"two rows for {} have the same {key:?}",
				E::TABLE
			)));
		}
	}
	Ok(())
}

/// The SQL that all entities share. The stores for users, roles and so on are built on it.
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
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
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
			.fetch_optional_on(&self.pool)
			.await
	}

	/// Finds nothing for text with a null character. `PostgreSQL` would fail, and a name that someone
	/// typed in must not look like a fault of the database.
	pub(crate) async fn find_one_by_text<'a>(
		&self,
		column: &str,
		text: &'a str,
	) -> Result<Option<E>, sqlx::Error>
	where
		&'a str: Encode<'a, DB> + Type<DB>,
	{
		if text.contains('\0') {
			return Ok(None);
		}
		self.find_one_by(column, text).await
	}
}

impl<DB, E> BaseStore<DB, E>
where
	DB: Dialect,
	E: SqlEntity<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
{
	/// Multi-row INSERT, in chunks inside one transaction if need be. `suffix` is appended to
	/// each statement ("" for a plain create, the upsert clause for an upsert).
	async fn insert_many(&self, entities: &[E], suffix: &str) -> Result<u64, sqlx::Error> {
		if entities.is_empty() {
			return Ok(0); // INSERT with no VALUES rows is invalid SQL
		}
		check_texts::<DB, E>(entities)?;
		// Every row binds one parameter per column.
		let rows_per_chunk =
			(max_bind_params::<DB>() / E::COLUMNS.len().max(1)).clamp(1, MAX_ROWS_PER_STATEMENT);

		if entities.len() <= rows_per_chunk {
			// A single statement is atomic by itself.
			let mut q = insert_statement(entities, suffix);
			return Ok(q.build().execute_on(&self.pool).await?.rows_affected());
		}
		let mut connection = TransactionConnection::acquire(&self.pool).await?;
		let mut tx = connection.begin().await?;
		let mut affected = 0;
		for chunk in entities.chunks(rows_per_chunk) {
			let mut q = insert_statement(chunk, suffix);
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		connection.release();
		Ok(affected)
	}
}

impl<DB, E> Repository<E> for BaseStore<DB, E>
where
	DB: Dialect,
	E: SqlEntity<DB> + for<'r> FromRow<'r, DB::Row>,
	<E as Entity>::Id: SqlKey<DB>,
	for<'c> &'c Pool<DB>: Executor<'c, Database = DB>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	for<'q> <DB as Database>::Arguments: IntoArguments<DB>,
	<DB as Database>::QueryResult: RowsAffected,
	for<'r> (i64,): FromRow<'r, DB::Row>,
{
	type Error = sqlx::Error;

	async fn find_by_id(&self, id: &<E as Entity>::Id) -> Result<Option<E>, Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} WHERE ",
			quote_list::<DB>(E::COLUMNS),
			DB::quote(E::TABLE),
		));
		push_key(&mut q, E::KEY_COLUMNS, id)?;
		q.build_query_as::<E>().fetch_optional_on(&self.pool).await
	}

	async fn exists(&self, id: &<E as Entity>::Id) -> Result<bool, Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!(
			"SELECT COUNT(*) FROM {} WHERE ",
			DB::quote(E::TABLE)
		));
		push_key(&mut q, E::KEY_COLUMNS, id)?;
		let (count,): (i64,) = q.build_query_as().fetch_one_on(&self.pool).await?;
		Ok(count > 0)
	}

	async fn create(&self, entity: &E) -> Result<(), Self::Error> {
		check_texts::<DB, E>(std::slice::from_ref(entity))?;
		let mut q = QueryBuilder::<DB>::new(format!(
			"INSERT INTO {} ({}) VALUES (",
			DB::quote(E::TABLE),
			quote_list::<DB>(E::COLUMNS),
		));
		entity.bind_columns(&mut ColumnBinder::insert(&mut q));
		q.push(")").build().execute_on(&self.pool).await?;
		Ok(())
	}

	async fn update(&self, entity: &E) -> Result<(), Self::Error> {
		check_texts::<DB, E>(std::slice::from_ref(entity))?;
		let mut q = update_statement::<DB, E>(entity)?;
		let found = q.build().execute_on(&self.pool).await?.rows_affected() > 0;
		// MySQL counts only changed rows if the host turned `found_rows` off.
		if found || self.exists(&entity.id()).await? {
			Ok(())
		} else {
			Err(sqlx::Error::RowNotFound)
		}
	}

	async fn delete(&self, id: &<E as Entity>::Id) -> Result<bool, Self::Error> {
		let mut q = QueryBuilder::<DB>::new(format!("DELETE FROM {} WHERE ", DB::quote(E::TABLE)));
		push_key(&mut q, E::KEY_COLUMNS, id)?;
		let result = q.build().execute_on(&self.pool).await?;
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
		// MySQL would not notice a wrong one, and could then overwrite an unrelated row.
		let is_conflict_target = |key: &[&str]| {
			key.len() == conflict_columns.len() && key.iter().all(|c| conflict_columns.contains(c))
		};
		if !is_conflict_target(E::KEY_COLUMNS)
			&& !E::UNIQUE_KEYS.iter().copied().any(is_conflict_target)
		{
			return Err(sqlx::Error::Protocol(format!(
				"{conflict_columns:?} is not a unique key of {}",
				E::TABLE
			)));
		}
		check_distinct::<DB, E>(entities, conflict_columns)?;
		// Overwrite everything except the primary key and the conflict columns.
		let update_columns: Vec<&str> = E::COLUMNS
			.iter()
			.copied()
			.filter(|c| !E::KEY_COLUMNS.contains(c) && !conflict_columns.contains(c))
			.collect();
		let clause = upsert_clause::<DB>(conflict_columns, &update_columns)?;
		self.insert_many(entities, &clause)
			.await
			.map_err(upsert_error::<DB>)?;
		// The databases count differently: MySQL reports 2 for a changed row.
		Ok(entities.len() as u64)
	}

	async fn bulk_update(&self, entities: &[E]) -> Result<u64, Self::Error> {
		if entities.is_empty() {
			return Ok(0);
		}
		check_texts::<DB, E>(entities)?;
		let mut connection = TransactionConnection::acquire(&self.pool).await?;
		let mut tx = connection.begin().await?;
		let mut affected = 0;
		for entity in entities {
			let mut q = update_statement::<DB, E>(entity)?;
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		connection.release();
		Ok(affected)
	}

	async fn bulk_delete(&self, ids: &[<E as Entity>::Id]) -> Result<u64, Self::Error> {
		if ids.is_empty() {
			return Ok(0); // "IN ()" is invalid SQL
		}
		let mut connection = TransactionConnection::acquire(&self.pool).await?;
		let mut tx = connection.begin().await?;
		let mut affected = 0;
		for chunk in ids.chunks(MAX_KEYS_PER_STATEMENT) {
			let mut q =
				QueryBuilder::<DB>::new(format!("DELETE FROM {} WHERE ", DB::quote(E::TABLE)));
			for (i, id) in chunk.iter().enumerate() {
				q.push(if i > 0 { " OR (" } else { "(" });
				push_key(&mut q, E::KEY_COLUMNS, id)?;
				q.push(")");
			}
			affected += q.build().execute(&mut *tx).await?.rows_affected();
		}
		tx.commit().await?;
		connection.release();
		Ok(affected)
	}

	async fn find_page(&self, request: &PageRequest) -> Result<Page<E>, Self::Error> {
		// The key comes last, so pages never overlap when the sort column has duplicates.
		let mut order = Vec::new();
		if let Some((column, descending)) = request.order() {
			let direction = if descending { "DESC" } else { "ASC" };
			let column = DB::quote(checked_column::<DB, E>(column)?);
			order.push(format!("{column} {direction}"));
		}
		order.extend(E::KEY_COLUMNS.iter().map(|c| DB::quote(c)));

		let (total,): (i64,) =
			QueryBuilder::<DB>::new(format!("SELECT COUNT(*) FROM {}", DB::quote(E::TABLE)))
				.build_query_as::<(i64,)>()
				.fetch_one_on(&self.pool)
				.await?;

		// LIMIT/OFFSET are u64 values, so formatting them into the SQL cannot inject anything.
		let items = QueryBuilder::<DB>::new(format!(
			"SELECT {} FROM {} ORDER BY {} LIMIT {} OFFSET {}",
			quote_list::<DB>(E::COLUMNS),
			DB::quote(E::TABLE),
			order.join(", "),
			request.per_page(),
			request.offset(),
		))
		.build_query_as::<E>()
		.fetch_all_on(&self.pool)
		.await?;

		Ok(Page::new(items, u64::try_from(total).unwrap_or(0), request))
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
	use super::*;
	use crate::infra::helpers::sql_entity::KeyBinder;

	/// Its key has two columns, and `id` is an ordinary one.
	struct Custom;

	#[derive(Clone)]
	struct CustomKey;

	impl Entity for Custom {
		type Id = CustomKey;

		fn id(&self) -> CustomKey {
			CustomKey
		}
	}

	impl SqlKey<sqlx::Sqlite> for CustomKey {
		fn bind_key(&self, b: &mut KeyBinder<'_, sqlx::Sqlite>) {
			b.bind("a").bind("b");
		}
	}

	impl SqlEntity<sqlx::Sqlite> for Custom {
		const TABLE: &'static str = "custom";
		const KEY_COLUMNS: &'static [&'static str] = &["a", "b"];
		const COLUMNS: &'static [&'static str] = &["a", "id", "b"];

		fn bind_columns(&self, b: &mut ColumnBinder<'_, sqlx::Sqlite>) {
			b.bind("a", "a").bind("id", "id").bind("b", "b");
		}
	}

	#[test]
	fn an_update_writes_every_column_outside_the_key() {
		let q = update_statement::<sqlx::Sqlite, _>(&Custom).unwrap();
		assert_eq!(
			q.sql().as_str(),
			"UPDATE `custom` SET `id` = ? WHERE `a` = ? AND `b` = ?"
		);
	}
}
