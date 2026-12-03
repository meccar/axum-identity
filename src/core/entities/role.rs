use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use ulid::Ulid;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct Role<TId> {
	pub id: TId,
	pub name: Option<String>,
	pub normalized_name: Option<String>,
	pub concurrency_stamp: Option<String>,
}

impl<TId: IdentityId> Role<TId> {
	pub fn new(id: TId, name: impl Into<String>) -> Self {
		Self {
			id,
			name: Some(name.into()),
			normalized_name: None,
			concurrency_stamp: Some(Ulid::generate().to_string()),
		}
	}

	pub fn create(name: impl Into<String>) -> Self {
		Self::new(TId::generate(), name)
	}
}

impl<TId> Entity for Role<TId> {
	type Id = TId;
	fn id(&self) -> &TId {
		&self.id
	}
}
