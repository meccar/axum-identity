use std::marker::PhantomData;

use crate::core::traits::user_token_store::UserTokenStore;

#[derive(Debug, Clone)]
pub struct UserTokenManager<TDb, TUserToken, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TUserToken>,
}

impl<TDb, TUserToken, TStore> UserTokenManager<TDb, TUserToken, TStore>
where
    TStore: UserTokenStore<TDb, TUserToken>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn set_token_async(&self, token: &TUserToken) -> Result<(), TStore::Error> {
        TStore::set_token(&self.db, token).await
    }

    pub async fn get_token_async(
        &self,
        user_id: &str,
        login_provider: &str,
        name: &str,
    ) -> Result<Option<TUserToken>, TStore::Error> {
        TStore::get_token(&self.db, user_id, login_provider, name).await
    }

    pub async fn remove_token_async(
        &self,
        user_id: &str,
        login_provider: &str,
        name: &str,
    ) -> Result<bool, TStore::Error> {
        TStore::remove_token(&self.db, user_id, login_provider, name).await
    }

    pub async fn remove_tokens_async(&self, user_id: &str) -> Result<usize, TStore::Error> {
        TStore::remove_tokens(&self.db, user_id).await
    }
}
