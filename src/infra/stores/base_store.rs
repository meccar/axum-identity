use std::marker::PhantomData;

use sqlx::SqlitePool;

#[derive(Clone, Debug)]
pub struct BaseStore<T> {
    pool: SqlitePool,
    _marker: PhantomData<T>,
}

impl<T> BaseStore<T> {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            _marker: PhantomData,
        }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}
