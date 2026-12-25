use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use ulid::Ulid;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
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
	/// Whether failed sign-ins can lock this user out.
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
			lockout_enabled: false,
			access_failed_count: 0,
		}
	}

	pub fn create(user_name: impl Into<String>) -> Self {
		Self::new(TId::generate(), user_name)
	}
}

impl<TId> Entity for UserAccount<TId> {
	type Id = TId;
	fn id(&self) -> &TId {
		&self.id
	}
}
