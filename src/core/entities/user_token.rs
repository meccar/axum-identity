use std::fmt;

use sqlx::FromRow;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

use super::redacted;

/// A named value stored for a user, such as a refresh token of an external provider.
///
/// The value is stored **as given**. Encrypt it first if a database reader must not use it, and
/// hash it if it only needs to be compared, as with recovery codes. For password resets and
/// sessions use `IdentityManager` and `SignInManager`, which do that.
///
/// Like [`UserAccount`](super::UserAccount), it cannot be serialized or deserialized:
///
/// ```compile_fail,E0277
/// fn send<T: serde::Serialize>(_: T) {}
/// send(axum_identity::UserToken::<String>::create("id".into(), "p".into(), "n".into(), "v"));
/// ```
///
/// ```compile_fail,E0277
/// fn receive<T: serde::de::DeserializeOwned>() {}
/// receive::<axum_identity::UserToken<String>>();
/// ```
#[derive(Clone, PartialEq, Eq, FromRow)]
#[non_exhaustive]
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

/// Hides the value.
impl<TId: fmt::Debug> fmt::Debug for UserToken<TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("UserToken")
			.field("user_id", &self.user_id)
			.field("login_provider", &self.login_provider)
			.field("name", &self.name)
			.field("value", &redacted(self.value.as_ref()))
			.finish()
	}
}

/// The composite primary key of a [`UserToken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserTokenKey<TId> {
	pub user_id: TId,
	pub login_provider: String,
	pub name: String,
}

impl<TId: IdentityId> Entity for UserToken<TId> {
	type Id = UserTokenKey<TId>;

	fn id(&self) -> Self::Id {
		UserTokenKey {
			user_id: self.user_id.clone(),
			login_provider: self.login_provider.clone(),
			name: self.name.clone(),
		}
	}
}
