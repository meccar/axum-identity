use std::fmt;
use std::future::Future;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;
use crate::core::security_token::TokenPurpose;

type StoreError<TId, S> = <S as Repository<UserAccount<TId>>>::Error;

/// Stores password reset and confirmation tokens, and sessions. [`SessionStore`](super::session_store::SessionStore) adds
/// what only sessions need.
///
/// It extends the user store because a token is only as good as the user's security stamp: both
/// have to be checked in one statement. A token is *live* while it has not expired and the user
/// still has the security stamp it was issued for.
///
/// Implementations receive hashes only, never a usable token.
pub trait SecurityTokenStore<TId: IdentityId>: UserAccountStore<TId> {
	/// Stores a token if the user exists and still has the security stamp in `token`, in one
	/// atomic statement. Returns `false`, storing nothing, otherwise.
	fn issue_token(
		&self,
		token: NewSecurityToken<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Returns the owner of a live token. For a session, its idle limit counts too.
	fn find_token_owner(
		&self,
		token_hash: &str,
		purpose: TokenPurpose,
		now: i64,
	) -> impl Future<Output = Result<Option<UserAccount<TId>>, StoreError<TId, Self>>> + Send;

	/// Changes the password if the user owns a live password reset token with this hash.
	///
	/// The check, the new password and the new security stamp must be one atomic statement. The new
	/// stamp is what makes the token, and every other one of that user, unusable. Returns `false`,
	/// changing nothing, otherwise.
	fn reset_password(
		&self,
		reset: PasswordReset<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Marks the user's email address or phone number as confirmed, if the user owns a live token with
	/// this hash for it, and deletes every live token of that user for the same purpose.
	///
	/// Must be one atomic step that checks that the user still has `security_stamp`, that the address
	/// is still `address`, that no administrator's lockout is in force, and that **this call** deleted
	/// the token: of parallel calls with one token, only one may succeed. Returns `false`, changing
	/// nothing, otherwise.
	fn confirm_contact(
		&self,
		confirmation: ContactConfirmation<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Deletes one token. Returns `false` if there was none.
	fn revoke_token(
		&self,
		token_hash: &str,
		purpose: TokenPurpose,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// Deletes the user's tokens for one purpose, and returns how many there were.
	fn revoke_tokens(
		&self,
		user_id: &TId,
		purpose: TokenPurpose,
	) -> impl Future<Output = Result<u64, StoreError<TId, Self>>> + Send;

	/// Deletes every token that has expired, and every session past its idle limit, and returns how many there were.
	fn delete_expired_tokens(
		&self,
		now: i64,
	) -> impl Future<Output = Result<u64, StoreError<TId, Self>>> + Send;
}

/// A token to store. Times are seconds since the Unix epoch.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct NewSecurityToken<'a, TId> {
	pub token_hash: &'a str,
	pub user_id: &'a TId,
	pub purpose: TokenPurpose,
	pub security_stamp: &'a str,
	pub created_at: i64,
	pub expires_at: i64,
}

impl<TId: fmt::Debug> fmt::Debug for NewSecurityToken<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("NewSecurityToken")
			.field("user_id", &self.user_id)
			.field("purpose", &self.purpose)
			.field("created_at", &self.created_at)
			.field("expires_at", &self.expires_at)
			.finish_non_exhaustive()
	}
}

/// What to check and what to write when a password reset token is used.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PasswordReset<'a, TId> {
	pub token_hash: &'a str,
	pub user_id: &'a TId,
	pub now: i64,
	pub password_hash: &'a str,
	pub security_stamp: &'a str,
	pub concurrency_stamp: &'a str,
}

impl<TId: fmt::Debug> fmt::Debug for PasswordReset<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("PasswordReset")
			.field("user_id", &self.user_id)
			.field("now", &self.now)
			.finish_non_exhaustive()
	}
}

/// What a confirmation token is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Contact {
	Email,
	Phone,
}

impl Contact {
	/// The purpose of the tokens that confirm it.
	#[must_use]
	pub const fn purpose(self) -> TokenPurpose {
		match self {
			Self::Email => TokenPurpose::EmailConfirmation,
			Self::Phone => TokenPurpose::PhoneConfirmation,
		}
	}
}

/// What to check and write for [`SecurityTokenStore::confirm_contact`].
#[non_exhaustive]
pub struct ContactConfirmation<'a, TId> {
	pub contact: Contact,
	/// The email address or phone number as stored for the user.
	pub address: &'a str,
	pub token_hash: &'a str,
	pub user_id: &'a TId,
	pub security_stamp: &'a str,
	pub now: i64,
	/// The new one, so that older copies of the user cannot be saved over the confirmation.
	pub concurrency_stamp: &'a str,
}

impl<'a, TId> ContactConfirmation<'a, TId> {
	/// The other texts are empty. Set all of them: an empty old value matches nothing, but an empty
	/// new one would be stored.
	#[must_use]
	pub fn new(contact: Contact, user_id: &'a TId, now: i64) -> Self {
		Self {
			contact,
			address: "",
			token_hash: "",
			user_id,
			security_stamp: "",
			now,
			concurrency_stamp: "",
		}
	}
}

impl<TId: fmt::Debug> fmt::Debug for ContactConfirmation<'_, TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("ContactConfirmation")
			.field("contact", &self.contact)
			.field("user_id", &self.user_id)
			.field("now", &self.now)
			.finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn debug_output_hides_hashes_and_stamps() {
		let token = NewSecurityToken {
			token_hash: "secret-1",
			user_id: &"alice",
			purpose: TokenPurpose::Session,
			security_stamp: "secret-2",
			created_at: 1,
			expires_at: 2,
		};
		let reset = PasswordReset {
			token_hash: "secret-1",
			user_id: &"alice",
			now: 1,
			password_hash: "secret-2",
			security_stamp: "secret-3",
			concurrency_stamp: "stamp",
		};
		let confirmation = ContactConfirmation {
			contact: Contact::Email,
			address: "secret-0",
			token_hash: "secret-1",
			user_id: &"alice",
			security_stamp: "secret-2",
			now: 1,
			concurrency_stamp: "stamp",
		};
		let text = format!("{token:?} {reset:?} {confirmation:?}");
		assert!(text.contains("alice"));
		assert!(!text.contains("secret"), "{text}");
	}
}
