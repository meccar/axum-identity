use std::marker::PhantomData;

use sqlx::{Database, Pool};

#[derive(Debug)]
pub struct IdentityBuilder<DB: Database, TUserId = String> {
	pool: Pool<DB>,
	_u: PhantomData<TUserId>,
}

impl<DB: Database> IdentityBuilder<DB, String> {
	pub fn new(pool: Pool<DB>) -> Self {
		Self {
			pool,
			_u: PhantomData,
		}
	}
}

impl<DB: Database, TUserId> IdentityBuilder<DB, TUserId> {
	pub fn user_id<T>(self) -> IdentityBuilder<DB, T> {
		IdentityBuilder {
			pool: self.pool,
			_u: PhantomData,
		}
	}
}
