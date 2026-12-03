use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct UserToken<TId> {
	pub user_id: TId,
	pub login_provider: String,
	pub name: String,
	pub value: Option<String>,
}

impl<TId: IdentityId> UserToken<TId> {
	pub fn new(
		user_id: TId,
		login_provider: String,
		name: String,
		value: impl Into<String>,
	) -> Self {
		Self {
			user_id,
			login_provider,
			name,
			value: Some(value.into()),
		}
	}

	pub fn create(
		user_id: TId,
		login_provider: String,
		name: String,
		value: impl Into<String>,
	) -> Self {
		Self::new(user_id, login_provider, name, value)
	}
}

impl<TId: IdentityId> Entity for UserToken<TId> {
	type Id = TId;

	fn id(&self) -> &TId {
		&self.user_id
	}
}
