use std::marker::PhantomData;

use crate::core::traits::role_store::RoleStore;

#[derive(Debug, Clone)]
pub struct RoleManager<TDb, TRole, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TRole>,
}

impl<TDb, TRole, TStore> RoleManager<TDb, TRole, TStore>
where
    TStore: RoleStore<TDb, TRole>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn find_by_id_async(&self, role_id: &str) -> Result<Option<TRole>, TStore::Error> {
        TStore::find_by_id(&self.db, role_id).await
    }

    pub async fn create_async(&self, role: &TRole) -> Result<(), TStore::Error> {
        TStore::create(&self.db, role).await
    }

    pub async fn find_by_name_async(&self, name: &str) -> Result<Option<TRole>, TStore::Error> {
        TStore::find_by_name(&self.db, name).await
    }

    pub async fn update_async(&self, role: &TRole) -> Result<(), TStore::Error> {
        TStore::update(&self.db, role).await
    }

    pub async fn delete_async(&self, role_id: &str) -> Result<bool, TStore::Error> {
        TStore::delete(&self.db, role_id).await
    }
}
