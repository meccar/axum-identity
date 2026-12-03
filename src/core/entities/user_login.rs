use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct UserLogin<TId> {
	pub login_provider: String,
	pub provider_key: String,
	pub provider_display_name: String,
	pub user_id: TId,
}

impl<TId: IdentityId> UserLogin<TId> {
	pub fn new(
		login_provider: String,
		provider_key: String,
		provider_display_name: String,
		user_id: TId,
	) -> Self {
		Self {
			login_provider,
			provider_key,
			provider_display_name,
			user_id,
		}
	}

	pub fn create(
		login_provider: String,
		provider_key: String,
		provider_display_name: String,
		user_id: TId,
	) -> Self {
		Self::new(login_provider, provider_key, provider_display_name, user_id)
	}
}

impl<TId: IdentityId> Entity for UserLogin<TId> {
	type Id = TId;

	fn id(&self) -> &TId {
		&self.user_id
	}
}
