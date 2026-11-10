use std::marker::PhantomData;

use crate::core::traits::user_login_store::UserLoginStore;

#[derive(Debug, Clone)]
pub struct UserLoginManager<TDb, TUserLogin, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TUserLogin>,
}

impl<TDb, TUserLogin, TStore> UserLoginManager<TDb, TUserLogin, TStore>
where
    TStore: UserLoginStore<TDb, TUserLogin>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn add_login_async(&self, login: &TUserLogin) -> Result<(), TStore::Error> {
        TStore::add_login(&self.db, login).await
    }

    pub async fn remove_login_async(
        &self,
        login_provider: &str,
        provider_key: &str,
    ) -> Result<bool, TStore::Error> {
        TStore::remove_login(&self.db, login_provider, provider_key).await
    }

    pub async fn get_logins_async(&self, user_id: &str) -> Result<Vec<TUserLogin>, TStore::Error> {
        TStore::get_logins(&self.db, user_id).await
    }

    pub async fn find_by_login_async(
        &self,
        login_provider: &str,
        provider_key: &str,
    ) -> Result<Option<TUserLogin>, TStore::Error> {
        TStore::find_by_login(&self.db, login_provider, provider_key).await
    }
}
