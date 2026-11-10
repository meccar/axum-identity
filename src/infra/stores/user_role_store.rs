use sqlx::SqlitePool;

use crate::core::entities::AspNetUserRole;
use crate::core::traits::user_role_store::UserRoleStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserRoleStore {
    base: BaseStore<AspNetUserRole>,
}

impl SqliteUserRoleStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserRoleStore<SqlitePool, AspNetUserRole> for SqliteUserRoleStore {
    type Error = sqlx::Error;

    async fn add_to_role(db: &SqlitePool, user_role: &AspNetUserRole) -> Result<(), Self::Error> {
        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)")
            .bind(&user_role.user_id)
            .bind(&user_role.role_id)
            .execute(db)
            .await?;

        Ok(())
    }

    async fn remove_from_role(
        db: &SqlitePool,
        user_id: &str,
        role_id: &str,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query("DELETE FROM user_roles WHERE user_id = ? AND role_id = ?")
            .bind(user_id)
            .bind(role_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn get_roles_for_user(db: &SqlitePool, user_id: &str) -> Result<Vec<AspNetUserRole>, Self::Error> {
        sqlx::query_as::<_, AspNetUserRole>(
            "SELECT user_id, role_id FROM user_roles WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_all(db)
        .await
    }

    async fn get_users_in_role(db: &SqlitePool, role_id: &str) -> Result<Vec<AspNetUserRole>, Self::Error> {
        sqlx::query_as::<_, AspNetUserRole>(
            "SELECT user_id, role_id FROM user_roles WHERE role_id = ?",
        )
        .bind(role_id)
        .fetch_all(db)
        .await
    }
}
