use std::marker::PhantomData;

use crate::core::traits::user_account_store::UserAccountStore;

#[derive(Debug, Clone)]
pub struct UserAccountManager<TDb, TUserAccount, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TUserAccount>,
}

impl<TDb, TUserAccount, TStore> UserAccountManager<TDb, TUserAccount, TStore>
where
    TStore: UserAccountStore<TDb, TUserAccount>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn find_by_id_async(&self, user_id: &str) -> Result<Option<TUserAccount>, TStore::Error> {
        TStore::find_by_id(&self.db, user_id).await
    }

    pub async fn find_by_email_async(
        &self,
        email: &str,
    ) -> Result<Option<TUserAccount>, TStore::Error> {
        TStore::find_by_email(&self.db, email).await
    }

    pub async fn create_async(&self, user: &TUserAccount) -> Result<(), TStore::Error> {
        TStore::create(&self.db, user).await
    }

    pub async fn update_async(&self, user: &TUserAccount) -> Result<(), TStore::Error> {
        TStore::update(&self.db, user).await
    }

    pub async fn delete_async(&self, user_id: &str) -> Result<bool, TStore::Error> {
        TStore::delete(&self.db, user_id).await
    }
}
