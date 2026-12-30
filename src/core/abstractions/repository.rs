use std::error::Error;

use crate::core::abstractions::internal::{Page, PageRequest};

/// Something that is stored, with its whole key.
pub trait Entity {
	/// Everything that identifies one row: the ID, or all the parts of a composite key.
	type Id;
	fn id(&self) -> Self::Id;
}

/// Reads and writes one kind of entity. Every store starts with it.
pub trait Repository<E: Entity>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn find_by_id(
		&self,
		id: &E::Id,
	) -> impl std::future::Future<Output = Result<Option<E>, Self::Error>> + Send;
	/// Whether the row exists.
	fn exists(&self, id: &E::Id) -> impl Future<Output = Result<bool, Self::Error>> + Send
	where
		E: Send,
		E::Id: Sync,
	{
		async { Ok(self.find_by_id(id).await?.is_some()) }
	}
	fn create(
		&self,
		entity: &E,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;
	/// Writes every column, whatever changed since `entity` was loaded. Fails if the row does not
	/// exist: the SQL stores return `sqlx::Error::RowNotFound`.
	///
	/// For users, prefer `IdentityManager::update`: an outdated copy written here brings back an old
	/// password, security stamp or lockout.
	///
	/// **Never pass on an entity made from a request.** A `UserLogin` or `UserToken` with the key of
	/// another user's would move to the user it names, or overwrite the value. Use `add_login` and
	/// `set_token`, with the ID of the signed-in user.
	fn update(
		&self,
		entity: &E,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;
	fn delete(
		&self,
		id: &E::Id,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

	/// bulk actions
	fn bulk_create(&self, entities: &[E]) -> impl Future<Output = Result<u64, Self::Error>> + Send;
	/// Inserts each entity, or overwrites the row that has the same values in `conflict_columns`.
	/// Returns how many entities were given, whether new, changed or unchanged.
	///
	/// `conflict_columns` must be the primary key or another unique key of the entity. The key of an
	/// existing row is kept. Fails, and changes nothing, if an entity collides with a row through any
	/// *other* unique key, or if two entities have the same values in `conflict_columns`. One case
	/// differs: if the new row carries the primary key of a third row, `MySQL` fails, and the others
	/// ignore that key, because the row found keeps its own.
	///
	/// Simultaneous batches that change the same rows in another order can deadlock. The database
	/// then ends one of them with an error, and it changed nothing: sort the batch, or try again.
	///
	/// This replaces whole rows on purpose. Never register users with it, and never pass on entities
	/// made from a request: a `UserLogin` moves to the user it names.
	fn bulk_upsert(
		&self,
		entities: &[E],
		conflict_columns: &[&str],
	) -> impl Future<Output = Result<u64, Self::Error>> + Send;
	/// Like [`Self::update`] for many: every column, without the checks of a manager. A missing row is
	/// no error: the result says how many there were.
	fn bulk_update(&self, entities: &[E]) -> impl Future<Output = Result<u64, Self::Error>> + Send;
	fn bulk_delete(&self, ids: &[E::Id]) -> impl Future<Output = Result<u64, Self::Error>> + Send;

	/// paginaition
	fn find_page(
		&self,
		request: &PageRequest,
	) -> impl Future<Output = Result<Page<E>, Self::Error>> + Send;
}
