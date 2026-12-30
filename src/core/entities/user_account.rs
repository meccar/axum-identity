use std::fmt;

use sqlx::FromRow;
use ulid::Ulid;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

use super::redacted;

/// A user as stored, including the password hash and the security stamp.
///
/// It implements neither `Serialize` nor `Deserialize`: a handler that returned one would publish
/// the secrets, and a handler that accepted one would let the caller confirm its own email address
/// or choose its own ID. Return a [`UserProfile`](super::UserProfile), and accept a type with only
/// the fields the caller may set.
///
/// ```compile_fail,E0277
/// fn send<T: serde::Serialize>(_: T) {}
/// send(axum_identity::UserAccount::<String>::create("alice"));
/// ```
///
/// ```compile_fail,E0277
/// fn receive<T: serde::de::DeserializeOwned>() {}
/// receive::<axum_identity::UserAccount<String>>();
/// ```
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, PartialEq, Eq, FromRow)]
#[non_exhaustive]
pub struct UserAccount<TId> {
	pub id: TId,
	pub user_name: Option<String>,
	pub normalized_user_name: Option<String>,
	pub email: Option<String>,
	pub normalized_email: Option<String>,
	pub email_confirmed: bool,
	pub password_hash: Option<String>,
	pub security_stamp: Option<String>,
	pub concurrency_stamp: Option<String>,
	pub phone_number: Option<String>,
	pub phone_number_confirmed: bool,
	pub two_factor_enabled: bool,
	/// When an administrator's lockout ends, in seconds since the Unix epoch. `None` means there
	/// is none. It applies whatever [`Self::lockout_enabled`] says.
	pub lockout_end: Option<i64>,
	/// When the lockout caused by failed sign-ins ends, in seconds since the Unix epoch.
	pub auto_lockout_end: Option<i64>,
	/// Whether failed sign-ins can lock this user out. [`Self::new`] turns it on, for users who are
	/// stored without `IdentityManager::create`, which decides by the options.
	pub lockout_enabled: bool,
	pub access_failed_count: i32,
}

impl<TId: IdentityId> UserAccount<TId> {
	pub fn new(id: TId, user_name: impl Into<String>) -> Self {
		Self {
			id,
			user_name: Some(user_name.into()),
			normalized_user_name: None,
			email: None,
			normalized_email: None,
			email_confirmed: false,
			password_hash: None,
			security_stamp: None,
			concurrency_stamp: Some(Ulid::generate().to_string()),
			phone_number: None,
			phone_number_confirmed: false,
			two_factor_enabled: false,
			lockout_end: None,
			auto_lockout_end: None,
			lockout_enabled: true,
			access_failed_count: 0,
		}
	}

	pub fn create(user_name: impl Into<String>) -> Self {
		Self::new(TId::generate(), user_name)
	}
}

/// Hides the password hash and the security stamp.
impl<TId: fmt::Debug> fmt::Debug for UserAccount<TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("UserAccount")
			.field("id", &self.id)
			.field("user_name", &self.user_name)
			.field("normalized_user_name", &self.normalized_user_name)
			.field("email", &self.email)
			.field("normalized_email", &self.normalized_email)
			.field("email_confirmed", &self.email_confirmed)
			.field("password_hash", &redacted(self.password_hash.as_ref()))
			.field("security_stamp", &redacted(self.security_stamp.as_ref()))
			.field("concurrency_stamp", &self.concurrency_stamp)
			.field("phone_number", &self.phone_number)
			.field("phone_number_confirmed", &self.phone_number_confirmed)
			.field("two_factor_enabled", &self.two_factor_enabled)
			.field("lockout_end", &self.lockout_end)
			.field("auto_lockout_end", &self.auto_lockout_end)
			.field("lockout_enabled", &self.lockout_enabled)
			.field("access_failed_count", &self.access_failed_count)
			.finish()
	}
}

impl<TId: Clone> Entity for UserAccount<TId> {
	type Id = TId;
	fn id(&self) -> TId {
		self.id.clone()
	}
}
