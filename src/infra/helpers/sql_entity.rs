use sqlx::{Encode, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::sql_entity::SqlKey;

pub(crate) fn quote_list<DB: Dialect>(idents: &[&str]) -> String {
	idents
		.iter()
		.map(|c| DB::quote(c))
		.collect::<Vec<_>>()
		.join(", ")
}

#[derive(Debug, Clone, Copy)]
enum Mode {
	Insert,
	Update {
		id_column: &'static str,
		/// Other columns to leave alone.
		except: &'static [&'static str],
	},
}

/// Binds the values of an entity's columns to an `INSERT` or `UPDATE`.
pub struct ColumnBinder<'qb, DB: Dialect> {
	qb: &'qb mut QueryBuilder<DB>,
	mode: Mode,
	first: bool,
}

impl<'qb, 'args, DB: Dialect> ColumnBinder<'qb, DB> {
	#[must_use]
	pub fn insert(qb: &'qb mut QueryBuilder<DB>) -> Self {
		Self {
			qb,
			mode: Mode::Insert,
			first: true,
		}
	}

	#[must_use]
	pub fn update(qb: &'qb mut QueryBuilder<DB>, id_column: &'static str) -> Self {
		Self::update_except(qb, id_column, &[])
	}

	#[must_use]
	pub(crate) fn update_except(
		qb: &'qb mut QueryBuilder<DB>,
		id_column: &'static str,
		except: &'static [&'static str],
	) -> Self {
		Self {
			qb,
			mode: Mode::Update { id_column, except },
			first: true,
		}
	}

	pub fn bind<T>(&mut self, column: &str, value: T) -> &mut Self
	where
		T: 'args + Encode<'args, DB> + Type<DB>,
	{
		if let Mode::Update { id_column, except } = self.mode
			&& (id_column == column || except.contains(&column))
		{
			return self;
		}
		if !self.first {
			self.qb.push(", ");
		}
		self.first = false;
		if matches!(self.mode, Mode::Update { .. }) {
			self.qb.push(DB::quote(column)).push(" = ");
		}
		self.qb.push_bind(value);
		self
	}
}

impl<DB: Dialect> std::fmt::Debug for ColumnBinder<'_, DB> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ColumnBinder")
			.field("mode", &self.mode)
			.field("first", &self.first)
			.finish()
	}
}

/// Writes `column = value AND ...` for a primary key.
pub struct KeyBinder<'qb, DB: Dialect> {
	qb: &'qb mut QueryBuilder<DB>,
	columns: &'static [&'static str],
	bound: usize,
}

impl<'qb, 'args, DB: Dialect> KeyBinder<'qb, DB> {
	fn new(qb: &'qb mut QueryBuilder<DB>, columns: &'static [&'static str]) -> Self {
		Self {
			qb,
			columns,
			bound: 0,
		}
	}

	/// Binds the value of the next key column.
	pub fn bind<T>(&mut self, value: T) -> &mut Self
	where
		T: 'args + Encode<'args, DB> + Type<DB>,
	{
		if let Some(column) = self.columns.get(self.bound) {
			if self.bound > 0 {
				self.qb.push(" AND ");
			}
			self.qb.push(DB::quote(column)).push(" = ").push_bind(value);
		}
		self.bound += 1;
		self
	}
}

impl<DB: Dialect> std::fmt::Debug for KeyBinder<'_, DB> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("KeyBinder")
			.field("columns", &self.columns)
			.field("bound", &self.bound)
			.finish_non_exhaustive()
	}
}

/// Adds the condition that selects exactly the row with this key.
///
/// Fails unless the key has one value per column: a shorter condition would match other rows too.
pub(crate) fn push_key<DB: Dialect>(
	qb: &mut QueryBuilder<DB>,
	columns: &'static [&'static str],
	key: &impl SqlKey<DB>,
) -> Result<(), sqlx::Error> {
	let mut binder = KeyBinder::new(qb, columns);
	key.bind_key(&mut binder);
	if binder.bound == columns.len() && !columns.is_empty() {
		Ok(())
	} else {
		Err(sqlx::Error::Protocol(format!(
			"the key has {} values for the columns {columns:?}",
			binder.bound
		)))
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
	use super::*;

	/// A key that forgets one of its columns or has one too many.
	#[derive(Clone)]
	struct Parts(usize);

	impl SqlKey<sqlx::Sqlite> for Parts {
		fn bind_key(&self, b: &mut KeyBinder<'_, sqlx::Sqlite>) {
			for _ in 0..self.0 {
				b.bind("value");
			}
		}
	}

	#[test]
	fn a_key_must_have_a_value_for_every_column() {
		let push = |columns, parts| {
			let mut q = QueryBuilder::<sqlx::Sqlite>::new("");
			push_key(&mut q, columns, &Parts(parts)).map(|()| q.sql().as_str().to_owned())
		};
		assert_eq!(push(&["a", "b"], 2).unwrap(), "`a` = ? AND `b` = ?");
		for (columns, parts) in [
			(&["a", "b"][..], 1),
			(&["a", "b"], 3),
			(&["a"], 0),
			(&[], 0),
		] {
			assert!(push(columns, parts).is_err(), "{columns:?} {parts}");
		}
	}
}
