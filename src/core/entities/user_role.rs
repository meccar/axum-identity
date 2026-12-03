use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct UserRole<TId> {
	pub user_id: TId,
	pub role_id: TId,
}

impl<TId: IdentityId> UserRole<TId> {
	pub fn new(user_id: TId, role_id: TId) -> Self {
		Self { user_id, role_id }
	}

	pub fn create(user_id: TId, role_id: TId) -> Self {
		Self::new(user_id, role_id)
	}
}

impl<TId: IdentityId> Entity for UserRole<TId> {
	type Id = TId;

	fn id(&self) -> &TId {
		&self.user_id
	}
}
