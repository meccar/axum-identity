use sqlx::SqlitePool;

use crate::core::entities::User;
use crate::core::traits::user_store::UserStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserStore {
    base: BaseStore<User>,
}

impl SqliteUserStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserStore<SqlitePool, User> for SqliteUserStore {
    type Error = sqlx::Error;

    async fn find_by_email(db: &SqlitePool, email: &str) -> Result<Option<User>, Self::Error> {
        sqlx::query_as::<_, User>(
            "SELECT id, email, password_hash FROM users WHERE email = ?",
        )
        .bind(email)
        .fetch_optional(db)
        .await
    }

    async fn create(db: &SqlitePool, user: &User, password_hash: &str) -> Result<(), Self::Error> {
        sqlx::query("INSERT INTO users (email, password_hash) VALUES (?, ?)")
            .bind(&user.email)
            .bind(password_hash)
            .execute(db)
            .await?;

        Ok(())
    }
}