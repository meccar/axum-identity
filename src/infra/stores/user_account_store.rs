use sqlx::SqlitePool;

use crate::core::entities::AspNetUserAccount;
use crate::core::traits::user_account_store::UserAccountStore;
use crate::infra::stores::base_store::BaseStore;

#[derive(Clone, Debug)]
pub struct SqliteUserAccountStore {
    base: BaseStore<AspNetUserAccount>,
}

impl SqliteUserAccountStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            base: BaseStore::new(pool),
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        self.base.pool()
    }
}

impl UserAccountStore<SqlitePool, AspNetUserAccount> for SqliteUserAccountStore {
    type Error = sqlx::Error;

    async fn find_by_id(
        db: &SqlitePool,
        user_id: &str,
    ) -> Result<Option<AspNetUserAccount>, Self::Error> {
        sqlx::query_as::<_, AspNetUserAccount>(
            "SELECT id, user_name, normalized_user_name, email, normalized_email, email_confirmed, password_hash, security_stamp, concurrency_stamp, phone_number, phone_number_confirmed, two_factor_enabled, lockout_end, lockout_enabled, access_failed_count FROM user_accounts WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(db)
        .await
    }

    async fn find_by_email(
        db: &SqlitePool,
        email: &str,
    ) -> Result<Option<AspNetUserAccount>, Self::Error> {
        sqlx::query_as::<_, AspNetUserAccount>(
            "SELECT id, user_name, normalized_user_name, email, normalized_email, email_confirmed, password_hash, security_stamp, concurrency_stamp, phone_number, phone_number_confirmed, two_factor_enabled, lockout_end, lockout_enabled, access_failed_count FROM user_accounts WHERE email = ?",
        )
        .bind(email)
        .fetch_optional(db)
        .await
    }

    async fn create(db: &SqlitePool, user: &AspNetUserAccount) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO user_accounts (id, user_name, normalized_user_name, email, normalized_email, email_confirmed, password_hash, security_stamp, concurrency_stamp, phone_number, phone_number_confirmed, two_factor_enabled, lockout_end, lockout_enabled, access_failed_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&user.id)
        .bind(user.user_name.as_deref())
        .bind(user.normalized_user_name.as_deref())
        .bind(user.email.as_deref())
        .bind(user.normalized_email.as_deref())
        .bind(user.email_confirmed)
        .bind(user.password_hash.as_deref())
        .bind(user.security_stamp.as_deref())
        .bind(user.concurrency_stamp.as_deref())
        .bind(user.phone_number.as_deref())
        .bind(user.phone_number_confirmed)
        .bind(user.two_factor_enabled)
        .bind(user.lockout_end.as_deref())
        .bind(user.lockout_enabled)
        .bind(user.access_failed_count)
        .execute(db)
        .await?;

        Ok(())
    }

    async fn update(db: &SqlitePool, user: &AspNetUserAccount) -> Result<(), Self::Error> {
        sqlx::query(
            "UPDATE user_accounts SET user_name = ?, normalized_user_name = ?, email = ?, normalized_email = ?, email_confirmed = ?, password_hash = ?, security_stamp = ?, concurrency_stamp = ?, phone_number = ?, phone_number_confirmed = ?, two_factor_enabled = ?, lockout_end = ?, lockout_enabled = ?, access_failed_count = ? WHERE id = ?",
        )
        .bind(user.user_name.as_deref())
        .bind(user.normalized_user_name.as_deref())
        .bind(user.email.as_deref())
        .bind(user.normalized_email.as_deref())
        .bind(user.email_confirmed)
        .bind(user.password_hash.as_deref())
        .bind(user.security_stamp.as_deref())
        .bind(user.concurrency_stamp.as_deref())
        .bind(user.phone_number.as_deref())
        .bind(user.phone_number_confirmed)
        .bind(user.two_factor_enabled)
        .bind(user.lockout_end.as_deref())
        .bind(user.lockout_enabled)
        .bind(user.access_failed_count)
        .bind(&user.id)
        .execute(db)
        .await?;

        Ok(())
    }

    async fn delete(db: &SqlitePool, user_id: &str) -> Result<bool, Self::Error> {
        let result = sqlx::query("DELETE FROM user_accounts WHERE id = ?")
            .bind(user_id)
            .execute(db)
            .await?;

        Ok(result.rows_affected() > 0)
    }
}
