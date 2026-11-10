use std::marker::PhantomData;

use crate::core::traits::user_claim_store::UserClaimStore;

#[derive(Debug, Clone)]
pub struct UserClaimManager<TDb, TUserClaim, TStore> {
    db: TDb,
    store: TStore,
    _marker: PhantomData<TUserClaim>,
}

impl<TDb, TUserClaim, TStore> UserClaimManager<TDb, TUserClaim, TStore>
where
    TStore: UserClaimStore<TDb, TUserClaim>,
{
    pub fn new(db: TDb, store: TStore) -> Self {
        Self {
            db,
            store,
            _marker: PhantomData,
        }
    }

    pub async fn add_claim_async(&self, claim: &TUserClaim) -> Result<(), TStore::Error> {
        TStore::add_claim(&self.db, claim).await
    }

    pub async fn get_claims_async(&self, user_id: &str) -> Result<Vec<TUserClaim>, TStore::Error> {
        TStore::get_claims(&self.db, user_id).await
    }

    pub async fn remove_claim_async(&self, claim_id: i64) -> Result<bool, TStore::Error> {
        TStore::remove_claim(&self.db, claim_id).await
    }

    pub async fn remove_claims_async(&self, user_id: &str) -> Result<usize, TStore::Error> {
        TStore::remove_claims(&self.db, user_id).await
    }
}
