use sqlx::SqlitePool;

use crate::core::entities::AspNetUserClaim;
use crate::core::traits::user_claim_store::UserClaimStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserClaimStore {
    base: BaseStore<AspNetUserClaim>,
}

impl SqliteUserClaimStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserClaimStore<SqlitePool, AspNetUserClaim> for SqliteUserClaimStore {
    type Error = sqlx::Error;

    async fn add_claim(db: &SqlitePool, claim: &AspNetUserClaim) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO user_claims (user_id, claim_type, claim_value) VALUES (?, ?, ?)",
        )
        .bind(&claim.user_id)
        .bind(claim.claim_type.as_deref())
        .bind(claim.claim_value.as_deref())
        .execute(db)
        .await?;

        Ok(())
    }

    async fn get_claims(db: &SqlitePool, user_id: &str) -> Result<Vec<AspNetUserClaim>, Self::Error> {
        sqlx::query_as::<_, AspNetUserClaim>(
            "SELECT id, user_id, claim_type, claim_value FROM user_claims WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_all(db)
        .await
    }

    async fn remove_claim(db: &SqlitePool, claim_id: i64) -> Result<bool, Self::Error> {
        let result = sqlx::query("DELETE FROM user_claims WHERE id = ?")
            .bind(claim_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn remove_claims(db: &SqlitePool, user_id: &str) -> Result<usize, Self::Error> {
        let result = sqlx::query("DELETE FROM user_claims WHERE user_id = ?")
            .bind(user_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() as usize)
    }
}
