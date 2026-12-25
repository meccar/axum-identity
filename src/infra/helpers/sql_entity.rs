use sqlx::{Encode, QueryBuilder, Type};

use crate::core::abstractions::public::Dialect;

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
