use std::marker::PhantomData;

use crate::core::traits::user_role_store::UserRoleStore;

#[derive(Debug, Clone)]
pub struct UserRoleManager<TDb, TUserRole, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TUserRole>,
}

impl<TDb, TUserRole, TStore> UserRoleManager<TDb, TUserRole, TStore>
where
    TStore: UserRoleStore<TDb, TUserRole>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn add_to_role_async(&self, user_role: &TUserRole) -> Result<(), TStore::Error> {
        TStore::add_to_role(&self.db, user_role).await
    }

    pub async fn remove_from_role_async(
        &self,
        user_id: &str,
        role_id: &str,
    ) -> Result<bool, TStore::Error> {
        TStore::remove_from_role(&self.db, user_id, role_id).await
    }

    pub async fn get_roles_for_user_async(
        &self,
        user_id: &str,
    ) -> Result<Vec<TUserRole>, TStore::Error> {
        TStore::get_roles_for_user(&self.db, user_id).await
    }

    pub async fn get_users_in_role_async(
        &self,
        role_id: &str,
    ) -> Result<Vec<TUserRole>, TStore::Error> {
        TStore::get_users_in_role(&self.db, role_id).await
    }
}
