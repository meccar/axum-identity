use std::error::Error;

pub trait RoleStore<TDb, TRole>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn find_by_id(db: &TDb, role_id: &str) -> Result<Option<TRole>, Self::Error>;
    async fn find_by_name(db: &TDb, name: &str) -> Result<Option<TRole>, Self::Error>;
    async fn create(db: &TDb, role: &TRole) -> Result<(), Self::Error>;
    async fn update(db: &TDb, role: &TRole) -> Result<(), Self::Error>;
    async fn delete(db: &TDb, role_id: &str) -> Result<bool, Self::Error>;
}
