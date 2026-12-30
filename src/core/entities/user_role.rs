use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

/// Says that a user has a role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
#[non_exhaustive]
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

/// The composite primary key of a [`UserRole`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserRoleKey<TId> {
	pub user_id: TId,
	pub role_id: TId,
}

impl<TId: IdentityId> Entity for UserRole<TId> {
	type Id = UserRoleKey<TId>;

	fn id(&self) -> Self::Id {
		UserRoleKey {
			user_id: self.user_id.clone(),
			role_id: self.role_id.clone(),
		}
	}
}
