use std::error::Error;

use crate::core::abstractions::internal::{Page, PageRequest};

pub trait Entity {
	type Id;
	fn id(&self) -> &Self::Id;
}

pub trait Repository<E: Entity>: Send + Sync {
	type Error: Error + Send + Sync + 'static;

	fn find_by_id(
		&self,
		id: &E::Id,
	) -> impl std::future::Future<Output = Result<Option<E>, Self::Error>> + Send;
	fn create(
		&self,
		entity: &E,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;
	/// Writes every column, whatever changed since `entity` was loaded.
	///
	/// For users, prefer `IdentityManager::update`: an outdated copy written here brings back an old
	/// password, security stamp or lockout.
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
	fn bulk_upsert(
		&self,
		entities: &[E],
		conflict_columns: &[&str],
	) -> impl Future<Output = Result<u64, Self::Error>> + Send;
	fn bulk_update(&self, entities: &[E]) -> impl Future<Output = Result<u64, Self::Error>> + Send;
	fn bulk_delete(&self, ids: &[E::Id]) -> impl Future<Output = Result<u64, Self::Error>> + Send;

	/// paginaition
	fn find_page(
		&self,
		request: &PageRequest,
	) -> impl Future<Output = Result<Page<E>, Self::Error>> + Send;
}
