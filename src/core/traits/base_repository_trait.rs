pub trait BaseRepositoryTrait<T> {
    type Error;

    async fn find_by_id(&self, id: i64) -> Result<Option<T>, Self::Error>;
    async fn find_paginated(&self, limit: i64, offset: i64) -> Result<Vec<T>, Self::Error>;
    async fn delete(&self, id: i64) -> Result<bool, Self::Error>;
    async fn bulk_upsert(&self, items: &[(&str, i64)], ) -> Result<usize, Self::Error>;
}