use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

/// A statement about a user, such as `department` = `sales`. Compared exactly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
#[non_exhaustive]
pub struct UserClaim<TId> {
	pub id: TId,
	pub user_id: TId,
	pub claim_type: Option<String>,
	pub claim_value: Option<String>,
}

impl<TId: IdentityId> UserClaim<TId> {
	pub fn new(id: TId, user_id: TId) -> Self {
		Self {
			id,
			user_id,
			claim_type: None,
			claim_value: None,
		}
	}

	pub fn create(user_id: TId) -> Self {
		Self::new(TId::generate(), user_id)
	}
}

impl<TId: Clone> Entity for UserClaim<TId> {
	type Id = TId;
	fn id(&self) -> TId {
		self.id.clone()
	}
}
