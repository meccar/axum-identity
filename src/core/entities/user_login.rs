use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

/// Links an identity at an external provider to a user.
///
/// The user is not part of the key. Saving an existing login with another `user_id` through
/// `Repository::update` or `bulk_upsert` therefore hands that identity to the other user. To link,
/// use `UserLoginManager::add_login`, which refuses an identity that is already linked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
#[non_exhaustive]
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

/// The composite primary key of a [`UserLogin`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserLoginKey {
	pub login_provider: String,
	pub provider_key: String,
}

impl<TId: IdentityId> Entity for UserLogin<TId> {
	type Id = UserLoginKey;

	fn id(&self) -> Self::Id {
		UserLoginKey {
			login_provider: self.login_provider.clone(),
			provider_key: self.provider_key.clone(),
		}
	}
}
