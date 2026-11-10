use sqlx::SqlitePool;

use crate::core::entities::AspNetUserToken;
use crate::core::traits::user_token_store::UserTokenStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserTokenStore {
    base: BaseStore<AspNetUserToken>,
}

impl SqliteUserTokenStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserTokenStore<SqlitePool, AspNetUserToken> for SqliteUserTokenStore {
    type Error = sqlx::Error;

    async fn set_token(db: &SqlitePool, token: &AspNetUserToken) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO user_tokens (user_id, login_provider, name, value) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, login_provider, name) DO UPDATE SET value = excluded.value",
        )
        .bind(&token.user_id)
        .bind(&token.login_provider)
        .bind(&token.name)
        .bind(token.value.as_deref())
        .execute(db)
        .await?;

        Ok(())
    }

    async fn get_token(
        db: &SqlitePool,
        user_id: &str,
        login_provider: &str,
        name: &str,
    ) -> Result<Option<AspNetUserToken>, Self::Error> {
        sqlx::query_as::<_, AspNetUserToken>(
            "SELECT user_id, login_provider, name, value FROM user_tokens WHERE user_id = ? AND login_provider = ? AND name = ?",
        )
        .bind(user_id)
        .bind(login_provider)
        .bind(name)
        .fetch_optional(db)
        .await
    }

    async fn remove_token(
        db: &SqlitePool,
        user_id: &str,
        login_provider: &str,
        name: &str,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query(
            "DELETE FROM user_tokens WHERE user_id = ? AND login_provider = ? AND name = ?",
        )
        .bind(user_id)
        .bind(login_provider)
        .bind(name)
        .execute(db)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn remove_tokens(db: &SqlitePool, user_id: &str) -> Result<usize, Self::Error> {
        let result = sqlx::query("DELETE FROM user_tokens WHERE user_id = ?")
            .bind(user_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() as usize)
    }
}
