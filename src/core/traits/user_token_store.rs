use std::error::Error;

pub trait UserTokenStore<TDb, TUserToken>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn set_token(db: &TDb, token: &TUserToken) -> Result<(), Self::Error>;
    async fn get_token(db: &TDb, user_id: &str, login_provider: &str, name: &str)
        -> Result<Option<TUserToken>, Self::Error>;
    async fn remove_token(db: &TDb, user_id: &str, login_provider: &str, name: &str) -> Result<bool, Self::Error>;
    async fn remove_tokens(db: &TDb, user_id: &str) -> Result<usize, Self::Error>;
}
