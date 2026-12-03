use std::error::Error;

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
	fn update(
		&self,
		entity: &E,
	) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;
	fn delete(
		&self,
		id: &E::Id,
	) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;
}
