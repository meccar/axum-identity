use std::error::Error;

pub trait UserClaimStore<TDb, TUserClaim>: Send + Sync {
    type Error: Error + Send + Sync + 'static;

    async fn add_claim(db: &TDb, claim: &TUserClaim) -> Result<(), Self::Error>;
    async fn get_claims(db: &TDb, user_id: &str) -> Result<Vec<TUserClaim>, Self::Error>;
    async fn remove_claim(db: &TDb, claim_id: i64) -> Result<bool, Self::Error>;
    async fn remove_claims(db: &TDb, user_id: &str) -> Result<usize, Self::Error>;
}
