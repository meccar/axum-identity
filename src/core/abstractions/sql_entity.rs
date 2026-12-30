use std::borrow::Cow;

use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::infra::helpers::sql_entity::{ColumnBinder, KeyBinder};
use crate::infra::stores::db_id::DbId;

/// The most that a text column holds. Every database gets the limits of `MySQL`, because in its
/// non-strict mode it cuts off the rest without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TextLimit {
	/// Unicode code points, for `VARCHAR`.
	Characters(usize),
	/// Bytes of UTF-8, for `TEXT`.
	Bytes(usize),
}

impl TextLimit {
	pub(crate) const ID: Self = Self::Characters(36);
	pub(crate) const PROVIDER: Self = Self::Characters(128);
	pub(crate) const NAME: Self = Self::Characters(256);
	pub(crate) const LONG: Self = Self::Bytes(65_535);

	pub(crate) fn allows(self, text: &str) -> bool {
		match self {
			Self::Characters(most) => text.len() <= most || text.chars().count() <= most,
			Self::Bytes(most) => text.len() <= most,
		}
	}
}

/// A column that holds text, its value and its limit.
pub type TextColumn<'a> = (&'static str, Option<Cow<'a, str>>, TextLimit);

/// Maps an entity to its table.
pub trait SqlEntity<DB: Dialect>: Entity + Send + Sync + Unpin + 'static {
	const TABLE: &'static str;
	/// The primary key, when it is a single column.
	const ID_COLUMN: &'static str = "id";
	/// Every column of the primary key. Set this for a composite key, in the order in which
	/// [`SqlKey::bind_key`] binds the values of `Entity::Id`.
	const KEY_COLUMNS: &'static [&'static str] = &[Self::ID_COLUMN];
	/// The unique keys besides the primary key. `Repository::bulk_upsert` accepts only these and
	/// `KEY_COLUMNS` to find existing rows.
	const UNIQUE_KEYS: &'static [&'static [&'static str]] = &[];
	const COLUMNS: &'static [&'static str];

	fn bind_columns(&self, b: &mut ColumnBinder<'_, DB>);

	/// The columns that hold text, with those of [`Self::KEY_COLUMNS`] and [`Self::UNIQUE_KEYS`].
	///
	/// Before it writes a row, `BaseStore` refuses text that is over its limit or contains a null
	/// character, which `PostgreSQL` cannot store. `Repository::bulk_upsert` also uses this to
	/// find keys that occur twice. By default nothing is checked, and the databases differ.
	fn texts(&self) -> Vec<TextColumn<'_>> {
		Vec::new()
	}
}

/// A primary key that can be bound to a statement. Every single-column ID already is one.
pub trait SqlKey<DB: Dialect>: Clone + Send + Sync + 'static {
	/// Binds one value for each of the entity's [`SqlEntity::KEY_COLUMNS`], in the same order.
	fn bind_key(&self, b: &mut KeyBinder<'_, DB>);
}

impl<DB: Dialect, T: DbId<DB>> SqlKey<DB> for T {
	fn bind_key(&self, b: &mut KeyBinder<'_, DB>) {
		b.bind(self.clone());
	}
}
