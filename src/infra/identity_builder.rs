use std::marker::PhantomData;

use sqlx::{Database, Pool};

use crate::core::abstractions::IdentityKey;
use crate::core::config::IdentityOptions;

#[derive(Debug)]
pub struct IdentityBuilder<DB: Database, K = String> {
	pool: Pool<DB>,
	options: IdentityOptions,
	_key: PhantomData<K>,
}

impl<DB: Database> IdentityBuilder<DB, String> {
	#[must_use]
	pub fn new(pool: Pool<DB>) -> Self {
		Self {
			pool,
			options: IdentityOptions::default(),
			_key: PhantomData,
		}
	}
}

impl<DB: Database, K: IdentityKey> IdentityBuilder<DB, K> {
	#[must_use]
	pub fn with_key<T: IdentityKey>(self) -> IdentityBuilder<DB, T> {
		IdentityBuilder {
			pool: self.pool,
			options: self.options,
			_key: PhantomData,
		}
	}

	#[must_use]
	pub fn with_options(mut self, options: IdentityOptions) -> Self {
		self.options = options;
		self
	}

	#[must_use]
	pub fn pool(&self) -> &Pool<DB> {
		&self.pool
	}

	#[must_use]
	pub fn options(&self) -> &IdentityOptions {
		&self.options
	}
}
