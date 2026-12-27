use sqlx::pool::PoolConnection;
use sqlx::query::{Query, QueryAs};
use sqlx::{Acquire, Database, Executor, FromRow, IntoArguments, Pool, Transaction};

/// A connection for one transaction. Every transaction of the stores starts here, and [`QueryOn`] and
/// [`QueryAsOn`] use it for single statements.
///
/// The future of a request is dropped when the client hangs up. `sqlx-mysql` 0.9.1 cannot always end a
/// transaction that this cuts short: it forgets one whose `BEGIN` was not answered yet, and waits
/// forever after a statement that was still being prepared. So on `MySQL` the connection is closed
/// unless [`release`](Self::release) was called, and the server then undoes the transaction. That
/// also closes it after an error.
///
/// The drivers for `PostgreSQL` and `SQLite` cope, and their connection goes back to the pool: an
/// in-memory database lives in it.
#[derive(Debug)]
pub(super) struct TransactionConnection<DB: Database> {
	connection: PoolConnection<DB>,
	released: bool,
}

impl<DB: Database> TransactionConnection<DB> {
	pub(super) async fn acquire(pool: &Pool<DB>) -> Result<Self, sqlx::Error> {
		Ok(Self {
			// In a box, as in SQLx: it would make each future of the managers over 1 KB larger.
			connection: Box::pin(pool.acquire()).await?,
			released: false,
		})
	}

	/// Dropping the transaction without a commit undoes it.
	pub(super) async fn begin(&mut self) -> Result<Transaction<'_, DB>, sqlx::Error> {
		self.connection.begin().await
	}

	/// Lets the pool use the connection again. Only for a transaction that was committed, or dropped
	/// while no statement was running.
	pub(super) fn release(mut self) {
		self.released = true;
	}
}

impl<DB: Database> Drop for TransactionConnection<DB> {
	fn drop(&mut self) {
		if !self.released && DB::NAME == "MySQL" {
			self.connection.close_on_drop();
		}
	}
}

impl<DB: Database> TransactionConnection<DB> {
	/// Gives the connection back after a single statement that came to an end, also with an error of
	/// the database.
	fn finish<T>(self, result: Result<T, sqlx::Error>) -> Result<T, sqlx::Error> {
		if matches!(result, Ok(_) | Err(sqlx::Error::Database(_))) {
			self.release();
		}
		result
	}
}

/// Runs a single statement on a connection of the pool, instead of `execute(pool)`, which can lose the
/// connection for good on `MySQL`: see [`TransactionConnection`].
pub(super) trait QueryOn<DB: Database> {
	async fn execute_on(self, pool: &Pool<DB>) -> Result<DB::QueryResult, sqlx::Error>;
	async fn fetch_all_on(self, pool: &Pool<DB>) -> Result<Vec<DB::Row>, sqlx::Error>;
}

impl<DB> QueryOn<DB> for Query<'_, DB, <DB as Database>::Arguments>
where
	DB: Database,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	<DB as Database>::Arguments: IntoArguments<DB>,
{
	async fn execute_on(self, pool: &Pool<DB>) -> Result<DB::QueryResult, sqlx::Error> {
		let mut guard = TransactionConnection::acquire(pool).await?;
		let result = self.execute(&mut *guard.connection).await;
		guard.finish(result)
	}

	async fn fetch_all_on(self, pool: &Pool<DB>) -> Result<Vec<DB::Row>, sqlx::Error> {
		let mut guard = TransactionConnection::acquire(pool).await?;
		let result = self.fetch_all(&mut *guard.connection).await;
		guard.finish(result)
	}
}

/// The same as [`QueryOn`], for rows of a type.
pub(super) trait QueryAsOn<DB: Database, O> {
	async fn fetch_all_on(self, pool: &Pool<DB>) -> Result<Vec<O>, sqlx::Error>;
	async fn fetch_one_on(self, pool: &Pool<DB>) -> Result<O, sqlx::Error>;
	async fn fetch_optional_on(self, pool: &Pool<DB>) -> Result<Option<O>, sqlx::Error>;
}

impl<DB, O> QueryAsOn<DB, O> for QueryAs<'_, DB, O, <DB as Database>::Arguments>
where
	DB: Database,
	O: Send + Unpin + for<'r> FromRow<'r, DB::Row>,
	for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>,
	<DB as Database>::Arguments: IntoArguments<DB>,
{
	async fn fetch_all_on(self, pool: &Pool<DB>) -> Result<Vec<O>, sqlx::Error> {
		let mut guard = TransactionConnection::acquire(pool).await?;
		let result = self.fetch_all(&mut *guard.connection).await;
		guard.finish(result)
	}

	async fn fetch_one_on(self, pool: &Pool<DB>) -> Result<O, sqlx::Error> {
		let mut guard = TransactionConnection::acquire(pool).await?;
		let result = self.fetch_one(&mut *guard.connection).await;
		guard.finish(result)
	}

	async fn fetch_optional_on(self, pool: &Pool<DB>) -> Result<Option<O>, sqlx::Error> {
		let mut guard = TransactionConnection::acquire(pool).await?;
		let result = self.fetch_optional(&mut *guard.connection).await;
		guard.finish(result)
	}
}

#[cfg(test)]
mod tests {
	use std::path::{Path, PathBuf};

	const RUN: [&str; 7] = [
		"execute",
		"execute_many",
		"fetch",
		"fetch_many",
		"fetch_all",
		"fetch_one",
		"fetch_optional",
	];
	const START: [&str; 5] = ["acquire", "try_acquire", "begin", "try_begin", "begin_with"];

	/// Calls that run something without the guard, or take a connection or start a transaction past it.
	/// Wherever the line breaks are: comments and spaces are removed first.
	fn unguarded(source: &str) -> Vec<String> {
		let source = source.split("\n#[cfg(all(test").next().unwrap();
		let source = source.split("\n#[cfg(test)]").next().unwrap();
		let code: String = source
			.lines()
			.map(|line| line.split("//").next().unwrap())
			.flat_map(str::chars)
			.filter(|c| !c.is_whitespace())
			.collect();
		let mut found = Vec::new();
		for method in RUN.into_iter().chain(START) {
			for (at, name) in code.match_indices(method) {
				let (before, after) = (&code[..at], &code[at + name.len()..]);
				let called = before.ends_with('.') || before.ends_with("::");
				if !called || !(after.starts_with('(') || after.starts_with("::<")) {
					continue;
				}
				let guarded = if RUN.contains(&method) {
					// A connection that somebody else has taken.
					before.ends_with('.') && after.starts_with("(&mut*")
				} else {
					before.ends_with("TransactionConnection::")
						|| (method == "begin" && before.ends_with("connection."))
				};
				if !guarded {
					let start = code.floor_char_boundary(at.saturating_sub(30));
					let end = code.floor_char_boundary(at + 40);
					found.push(code[start..end].to_owned());
				}
			}
		}
		found
	}

	fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
		for entry in std::fs::read_dir(directory).unwrap() {
			let path = entry.unwrap().path();
			if path.is_dir() {
				sources(&path, found);
			} else if path.extension().is_some_and(|e| e == "rs") {
				found.push(path);
			}
		}
	}

	#[test]
	fn nothing_runs_directly_on_the_pool() {
		let mut files = Vec::new();
		sources(
			&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
			&mut files,
		);
		let mut migrations = Vec::new();
		let mut seen = 0;
		for path in files {
			let source = std::fs::read_to_string(&path).unwrap();
			// A rate limiter has a method `acquire` too.
			if path.ends_with(file!()) || !source.contains("sqlx") {
				continue;
			}
			seen += 1;
			let found = unguarded(&source);
			if path.ends_with("src/infra/migrations.rs") {
				migrations = found;
			} else {
				let path = path.display();
				assert!(
					found.is_empty(),
					"{path}: use `execute_on` etc.: {found:#?}"
				);
			}
		}
		assert!(seen > 10, "{seen}");
		// The only exception: a connection that `migrate` closes itself, except on SQLite.
		assert_eq!(migrations.len(), 2, "{migrations:#?}");
		assert!(migrations[0].contains("connection=pool.acquire()"));
		assert!(migrations[1].contains("connection.begin_with(begin)"));
	}

	/// RT-705: two of these used to pass.
	#[test]
	fn the_search_finds_whatever_goes_past_the_guard() {
		for wrong in [
			"let mut c = self.pool().acquire().await?; q.build().execute(&mut *c).await",
			"let mut tx = self.pool()\n\t\t\t.begin()\n\t\t\t.await?;",
			"let mut tx = self\n\t.pool() // from the host\n\t.begin().await?;",
			"q.build().execute(self.pool()).await",
			"q.build()\n\t.fetch_optional(\n\t\tself.pool(),\n\t)",
			"q.build().execute::<&Pool<DB>>(pool).await",
			"Executor::fetch_all(pool, q.build())",
			"let mut c = Pool::acquire(pool).await?;",
			"let p = self.pool(); p.try_begin().await",
		] {
			assert!(!unguarded(wrong).is_empty(), "{wrong}");
		}
		for right in [
			"let mut connection = TransactionConnection::acquire(self.pool()).await?;",
			"let mut tx = connection.begin().await?;\nq.build().execute(&mut *tx).await?;",
			"q.build().execute_on(self.pool()).await // not execute(pool)",
		] {
			assert_eq!(unguarded(right), Vec::<String>::new(), "{right}");
		}
	}
}
