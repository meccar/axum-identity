use std::error::Error;

pub trait UserLoginStore<TDb, TUserLogin>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn add_login(db: &TDb, login: &TUserLogin) -> Result<(), Self::Error>;
    async fn remove_login(db: &TDb, login_provider: &str, provider_key: &str) -> Result<bool, Self::Error>;
    async fn get_logins(db: &TDb, user_id: &str) -> Result<Vec<TUserLogin>, Self::Error>;
    async fn find_by_login(db: &TDb, login_provider: &str, provider_key: &str)
        -> Result<Option<TUserLogin>, Self::Error>;
}
