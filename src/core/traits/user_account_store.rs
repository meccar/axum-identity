use std::error::Error;

pub trait UserAccountStore<TDb, TUserAccount>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn find_by_id(db: &TDb, user_id: &str) -> Result<Option<TUserAccount>, Self::Error>;
    async fn find_by_email(db: &TDb, email: &str) -> Result<Option<TUserAccount>, Self::Error>;
    async fn create(db: &TDb, user: &TUserAccount) -> Result<(), Self::Error>;
    async fn update(db: &TDb, user: &TUserAccount) -> Result<(), Self::Error>;
    async fn delete(db: &TDb, user_id: &str) -> Result<bool, Self::Error>;
}
