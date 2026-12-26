use crate::core::abstractions::public::Dialect;
use crate::core::abstractions::repository::Entity;
use crate::infra::helpers::sql_entity::{ColumnBinder, KeyBinder};
use crate::infra::stores::db_id::DbId;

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
