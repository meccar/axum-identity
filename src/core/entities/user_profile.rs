use serde::Serialize;

use super::UserAccount;

/// The part of a user that may be shown to that user.
///
/// [`UserAccount`] cannot be serialized, because it holds the password hash and the security stamp.
/// Return this from a handler instead, or a type of your own. It still holds personal data, so do
/// not show it to other users.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct UserProfile<TId> {
	pub id: TId,
	pub user_name: Option<String>,
	pub email: Option<String>,
	pub email_confirmed: bool,
	pub phone_number: Option<String>,
	pub phone_number_confirmed: bool,
	pub two_factor_enabled: bool,
}

impl<TId: Clone> From<&UserAccount<TId>> for UserProfile<TId> {
	fn from(user: &UserAccount<TId>) -> Self {
		Self {
			id: user.id.clone(),
			user_name: user.user_name.clone(),
			email: user.email.clone(),
			email_confirmed: user.email_confirmed,
			phone_number: user.phone_number.clone(),
			phone_number_confirmed: user.phone_number_confirmed,
			two_factor_enabled: user.two_factor_enabled,
		}
	}
}
