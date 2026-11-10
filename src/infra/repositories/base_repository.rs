use sqlx::{Sqlite, SqlitePool, QueryBuilder};
use std::marker::PhantomData;

use crate::infra::helpers::table_entity::{self, TableEntity};
use crate::core::traits::base_repository_trait::{self, BaseRepositoryTrait};

pub struct BaseRepository<T> {
    pool: SqlitePool,
    _marker: PhantomData<T>,
}

impl<T> BaseRepository<T> {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            _marker: PhantomData,
        }
    }
}

impl<T> BaseRepositoryTrait<T> for BaseRepository<T>
where
    T: TableEntity + Unpin + Send,
{
    type Error = sqlx::Error;

    /// 1. Find by ID
    async fn find_by_id(&self, id: i64) -> Result<Option<T>, Self::Error> {
        let table = T::table_name();
        let query_str = format!("SELECT * FROM {} WHERE id = ?", table);

        sqlx::query_as(sqlx::AssertSqlSafe(query_str))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    /// 2. Pagination (Limit & Offset)
    async fn find_paginated(&self, limit: i64, offset: i64) -> Result<Vec<T>, Self::Error> {
        let table = T::table_name();
        let query_str = format!("SELECT * FROM {} LIMIT ? OFFSET ?", table);

        sqlx::query_as(sqlx::AssertSqlSafe(query_str))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
    }

    /// 3. Delete by ID
    async fn delete(&self, id: i64) -> Result<bool, Self::Error> {
        let table = T::table_name();
        let query_str = format!("DELETE FROM {} WHERE id = ?", table);

        let result = sqlx::query(sqlx::AssertSqlSafe(query_str))
            .bind(id)
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected() > 0)
    }

    /// 4. Bulk Upsert (SQLite ON CONFLICT DO UPDATE)
    async fn bulk_upsert(
        &self,
        items: &[(&str, i64)],
    ) -> Result<usize, Self::Error> {
        if items.is_empty() {
            return Ok(0);
        }

        let table = T::table_name();
        let query_str = format!(
            "INSERT INTO {} (id, name) ", 
            table
        );

        let mut query_builder: QueryBuilder<Sqlite> = QueryBuilder::new(query_str);

        query_builder.push_values(items, |mut b, (name, id)| {
            b.push_bind(id).push_bind(name);
        });

        query_builder.push(" ON CONFLICT(id) DO UPDATE SET name = excluded.name");

        let query = query_builder.build();
        let result = query.execute(&self.pool).await?;

        Ok(result.rows_affected() as usize)
    }
}
