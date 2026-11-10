use sqlx::SqlitePool;

use crate::core::entities::AspNetRole;
use crate::core::traits::role_store::RoleStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteRoleStore {
    base: BaseStore<AspNetRole>,
}

impl SqliteRoleStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl RoleStore<SqlitePool, AspNetRole> for SqliteRoleStore {
    type Error = sqlx::Error;

    async fn find_by_id(db: &SqlitePool, role_id: &str) -> Result<Option<AspNetRole>, Self::Error> {
        sqlx::query_as::<_, AspNetRole>(
            "SELECT id, name, normalized_name, concurrency_stamp FROM roles WHERE id = ?",
        )
        .bind(role_id)
        .fetch_optional(db)
        .await
    }

    async fn find_by_name(db: &SqlitePool, name: &str) -> Result<Option<AspNetRole>, Self::Error> {
        sqlx::query_as::<_, AspNetRole>(
            "SELECT id, name, normalized_name, concurrency_stamp FROM roles WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(db)
        .await
    }

    async fn create(db: &SqlitePool, role: &AspNetRole) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO roles (id, name, normalized_name, concurrency_stamp) VALUES (?, ?, ?, ?)",
        )
        .bind(&role.id)
        .bind(role.name.as_deref().unwrap_or_default())
        .bind(role.normalized_name.as_deref())
        .bind(role.concurrency_stamp.as_deref())
        .execute(db)
        .await?;

        Ok(())
    }

    async fn update(db: &SqlitePool, role: &AspNetRole) -> Result<(), Self::Error> {
        sqlx::query(
            "UPDATE roles SET name = ?, normalized_name = ?, concurrency_stamp = ? WHERE id = ?",
        )
        .bind(role.name.as_deref().unwrap_or_default())
        .bind(role.normalized_name.as_deref())
        .bind(role.concurrency_stamp.as_deref())
        .bind(&role.id)
        .execute(db)
        .await?;

        Ok(())
    }

    async fn delete(db: &SqlitePool, role_id: &str) -> Result<bool, Self::Error> {
        let result = sqlx::query("DELETE FROM roles WHERE id = ?")
            .bind(role_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() > 0)
    }
}
