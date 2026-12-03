use sqlx::{Database, Encode, QueryBuilder, Type};

pub struct ColumnBinder<'qb, DB: Database> {
	qb: &'qb mut QueryBuilder<DB>,
	update_id_column: Option<&'static str>,
	first: bool,
}

impl<'qb, 'args, DB: Database> ColumnBinder<'qb, DB> {
	pub fn insert(qb: &'qb mut QueryBuilder<DB>) -> Self {
		Self {
			qb,
			update_id_column: None,
			first: true,
		}
	}

	pub fn update(qb: &'qb mut QueryBuilder<DB>, id_column: &'static str) -> Self {
		Self {
			qb,
			update_id_column: Some(id_column),
			first: true,
		}
	}

	pub fn bind<T>(&mut self, column: &str, value: T) -> &mut Self
	where
		T: 'args + Encode<'args, DB> + Type<DB>,
	{
		if self.update_id_column == Some(column) {
			return self;
		}
		if !self.first {
			self.qb.push(", ");
		}
		self.first = false;
		if self.update_id_column.is_some() {
			self.qb.push(column).push(" = ");
		}
		self.qb.push_bind(value);
		self
	}
}

impl<'qb, DB: Database> std::fmt::Debug for ColumnBinder<'qb, DB> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ColumnBinder")
			.field("update_id_column", &self.update_id_column)
			.field("first", &self.first)
			.finish()
	}
}
