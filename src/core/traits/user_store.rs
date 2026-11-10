pub trait UserStore<TDb, TUser>: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn find_by_email(db: &TDb, email: &str) -> Result<Option<TUser>, Self::Error>;
    async fn create(db: &TDb, user: &TUser, password_hash: &str) -> Result<(), Self::Error>;
}
