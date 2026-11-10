use sqlx::SqlitePool;

use crate::core::entities::AspNetUserLogin;
use crate::core::traits::user_login_store::UserLoginStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserLoginStore {
    base: BaseStore<AspNetUserLogin>,
}

impl SqliteUserLoginStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserLoginStore<SqlitePool, AspNetUserLogin> for SqliteUserLoginStore {
    type Error = sqlx::Error;

    async fn add_login(db: &SqlitePool, login: &AspNetUserLogin) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO user_logins (login_provider, provider_key, provider_display_name, user_id) VALUES (?, ?, ?, ?)",
        )
        .bind(&login.login_provider)
        .bind(&login.provider_key)
        .bind(login.provider_display_name.as_deref())
        .bind(&login.user_id)
        .execute(db)
        .await?;

        Ok(())
    }

    async fn remove_login(
        db: &SqlitePool,
        login_provider: &str,
        provider_key: &str,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query(
            "DELETE FROM user_logins WHERE login_provider = ? AND provider_key = ?",
        )
        .bind(login_provider)
        .bind(provider_key)
        .execute(db)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn get_logins(db: &SqlitePool, user_id: &str) -> Result<Vec<AspNetUserLogin>, Self::Error> {
        sqlx::query_as::<_, AspNetUserLogin>(
            "SELECT login_provider, provider_key, provider_display_name, user_id FROM user_logins WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_all(db)
        .await
    }

    async fn find_by_login(
        db: &SqlitePool,
        login_provider: &str,
        provider_key: &str,
    ) -> Result<Option<AspNetUserLogin>, Self::Error> {
        sqlx::query_as::<_, AspNetUserLogin>(
            "SELECT login_provider, provider_key, provider_display_name, user_id FROM user_logins WHERE login_provider = ? AND provider_key = ?",
        )
        .bind(login_provider)
        .bind(provider_key)
        .fetch_optional(db)
        .await
    }
}
