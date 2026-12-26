use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::security::PasswordVerificationResult;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;

/// Defines the contract for identity management.
pub trait TIdentityManager<TId: IdentityId>: Send + Sync {
	/// The underlying identity store error type.
	type StoreError;

	/// Verifies a plaintext password against a stored password hash.
	///
	/// Computes on the calling thread, which can take tens of milliseconds. In async code, use
	/// [`IdentityManager::verify_password_async`](crate::IdentityManager::verify_password_async).
	///
	/// # Arguments
	///
	/// * `password` - The plaintext password to verify.
	/// * `password_hash` - The stored password hash.
	///
	/// # Returns
	///
	/// A verification status indicating success, failure, or rehash need.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::PasswordHash`] if password verification fails.
	#[deprecated(
		note = "blocks the calling thread and ignores the limits in `HashingOptions`: use `IdentityManager::verify_password_async`"
	)]
	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, IdentityError<Self::StoreError>>;

	/// Validates a plaintext password against the password policy.
	///
	/// # Arguments
	///
	/// * `password` - The plaintext password to validate.
	///
	/// # Returns
	///
	/// `Ok(())` if the password is valid, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::PasswordValidation`] if the password does not meet the policy requirements.
	fn validate_password(&self, password: &str) -> Result<(), IdentityError<Self::StoreError>>;

	/// Validates a username against the username policy.
	///
	/// # Arguments
	///
	/// * `user_name` - The username to validate.
	///
	/// # Returns
	///
	/// `Ok(())` if the username is valid, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::InvalidUserName`] if the username is not valid.
	fn validate_user_name(&self, user_name: &str) -> Result<(), IdentityError<Self::StoreError>>;

	/// Validates an email address against the email policy.
	///
	/// # Arguments
	///
	/// * `email` - The email address to validate.
	///
	/// # Returns
	///
	/// `Ok(())` if the email is valid, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::InvalidEmail`] if the email is not valid.
	fn validate_email(&self, email: &str) -> Result<(), IdentityError<Self::StoreError>>;

	/// Normalizes a username by applying the necessary transformations (e.g., trimming, casing).
	///
	/// # Arguments
	///
	/// * `user_name` - The username to normalize.
	///
	/// # Returns
	///
	/// The normalized username.
	fn normalize_user_name(&self, user_name: &str) -> String;

	/// Normalizes an email address by applying the necessary transformations (e.g., trimming, casing).
	///
	/// # Arguments
	///
	/// * `email` - The email address to normalize.
	///
	/// # Returns
	///
	/// The normalized email address.
	fn normalize_email(&self, email: &str) -> String;

	/// Hashes a password using the configured password hashing algorithm.
	///
	/// Computes on the calling thread, which can take tens of milliseconds. In async code, use
	/// [`IdentityManager::hash_password_async`](crate::IdentityManager::hash_password_async).
	///
	/// # Arguments
	///
	/// * `password` - The plaintext password to hash.
	///
	/// # Returns
	///
	/// The password hash.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::PasswordHash`] if password hashing fails.
	#[deprecated(
		note = "blocks the calling thread and ignores the limits in `HashingOptions`: use `IdentityManager::hash_password_async`"
	)]
	fn hash_password(&self, password: &str) -> Result<String, IdentityError<Self::StoreError>>;

	/// Creates a new user account.
	///
	/// Sets `lockout_enabled`, whatever its value in `user`, unless
	/// `LockoutOptions::allowed_for_new_users` is false. To exempt one user, call
	/// [`Self::set_lockout_enabled`] afterwards.
	///
	/// The names and the password are checked, and the password is hashed, before anyone looks whether
	/// the name or address is taken. So a taken one is not answered faster, and cannot be found out
	/// with a password that is refused anyway. The answer itself still tells: see the security model.
	///
	/// Neither address can be confirmed yet. To import a user whose address is known to be theirs, call
	/// `IdentityManager::confirm_email_without_proof` afterwards.
	///
	/// # Arguments
	///
	/// * `user` - The user account to create.
	/// * `password` - The plaintext password for the account.
	///
	/// # Returns
	///
	/// `Ok(())` if the account is created successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the account creation fails.
	fn create(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Checks if the provided password matches the stored password for the user.
	///
	/// Computes on the calling thread, which can take tens of milliseconds. In async code, use
	/// [`IdentityManager::check_password_async`](crate::IdentityManager::check_password_async).
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `password` - The plaintext password to check.
	///
	/// # Returns
	///
	/// `true` if the password matches, or `false` otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the password check fails.
	#[deprecated(
		note = "blocks the calling thread and ignores the limits in `HashingOptions`: use `IdentityManager::check_password_async`"
	)]
	fn check_password(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<Self::StoreError>>;

	/// Changes the password for the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `current_password` - The current password of the user.
	/// * `new_password` - The new plaintext password.
	///
	/// # Returns
	///
	/// `Ok(())` if the password is changed successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::PasswordMismatch`] if the current password is wrong,
	/// [`IdentityError::LockedOut`] if an administrator locked the user, or the errors of
	/// [`Self::update`]. An automatic lockout does not stop the change, and a wrong password here is
	/// not counted. For a signed-in user, prefer
	/// [`SignInManager::change_password`](crate::SignInManager::change_password), which limits them.
	fn change_password(
		&self,
		user: &mut UserAccount<TId>,
		current_password: &str,
		new_password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Sets a new password for the user, replacing any existing password.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `password` - The new plaintext password.
	///
	/// # Returns
	///
	/// `Ok(())` if the password is set successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if setting the password fails.
	fn set_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Removes the password from the user account, if any.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `Ok(())` if the password is removed successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if removing the password fails.
	fn remove_password(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Finds a user account by its username.
	///
	/// # Arguments
	///
	/// * `user_name` - The username to search for.
	///
	/// # Returns
	///
	/// The user account if found, or `None` if no such account exists.
	///
	/// # Errors
	///
	/// Returns an error if the lookup fails.
	fn find_by_name(
		&self,
		user_name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>>,
	> + Send;

	/// Finds a user account by its email address.
	///
	/// # Arguments
	///
	/// * `email` - The email address to search for.
	///
	/// # Returns
	///
	/// The user account if found, or `None` if no such account exists.
	///
	/// # Errors
	///
	/// Returns an error if the lookup fails.
	fn find_by_email(
		&self,
		email: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>>,
	> + Send;

	/// Finds a user account by its ID.
	///
	/// # Arguments
	///
	/// * `user_id` - The ID of the user to find.
	///
	/// # Returns
	///
	/// The user account if found, or `None` if no such account exists.
	///
	/// # Errors
	///
	/// Returns an error if the lookup fails.
	fn find_by_id(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>>,
	> + Send;

	/// Saves the user, except `access_failed_count`, `auto_lockout_end` and `lockout_end`, which have
	/// methods of their own.
	///
	/// `user` must be as recent as the stored row: load it, change it, save it. Every save renews
	/// `concurrency_stamp`, and so invalidates other copies.
	///
	/// A changed user name or email address is validated, and a new email address or phone number becomes
	/// unconfirmed. A changed user name, email address, phone number or two-factor setting also renews
	/// the security stamp, which ends every session and pending token of the user.
	///
	/// It cannot confirm anything: setting `email_confirmed` or `phone_number_confirmed` is refused with
	/// [`IdentityError::NotAllowed`].
	///
	/// To change a password, use [`Self::set_password`]. A `password_hash` other than the stored one
	/// is refused with [`IdentityError::ConcurrencyFailure`], unless `security_stamp` is new too:
	/// set both to import a hash.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::ConcurrencyFailure`] if the user changed since `user` was loaded, and
	/// [`IdentityError::UserNotFound`] if it no longer exists. Nothing is written in either case: load
	/// the user again and repeat the change. Do the same after a store error, because `user` keeps the
	/// values that were not saved. The other methods that change a user can return these too,
	/// except those for failed access and `set_lockout_end`.
	fn update(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Deletes a user account.
	///
	/// # Arguments
	///
	/// * `user` - The user account to delete.
	///
	/// # Returns
	///
	/// `true` if the account was deleted, or `false` if the account did not exist.
	///
	/// # Errors
	///
	/// Returns an error if the deletion fails.
	fn delete(
		&self,
		user: &UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<bool, IdentityError<Self::StoreError>>> + Send;

	/// Sets the email address for the user. A new address is unconfirmed, and ends every session and
	/// pending password reset of the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `email` - The new email address.
	///
	/// # Returns
	///
	/// `Ok(())` if the email is set successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if setting the email fails.
	fn set_email(
		&self,
		user: &mut UserAccount<TId>,
		email: Option<&str>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Sets the phone number for the user. A new number is unconfirmed, and ends every session and
	/// pending token of the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `phone_number` - The new phone number.
	///
	/// # Returns
	///
	/// `Ok(())` if the phone number is set successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if setting the phone number fails.
	fn set_phone_number(
		&self,
		user: &mut UserAccount<TId>,
		phone_number: Option<&str>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Enables or disables two-factor authentication for the user. A change ends every session and
	/// pending password reset of the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `enabled` - `true` to enable two-factor authentication, `false` to disable.
	///
	/// # Returns
	///
	/// `Ok(())` if the operation succeeds, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the operation fails.
	fn set_two_factor_enabled(
		&self,
		user: &mut UserAccount<TId>,
		enabled: bool,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Updates the security stamp for the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `Ok(())` if the security stamp is updated successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the update fails.
	fn update_security_stamp(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Counts a failed sign-in, and locks the user out when the limit is reached.
	///
	/// The count goes back to zero when a lockout starts, so the user has every attempt again once it
	/// ends. Failures during a lockout neither count nor extend it. Users with `lockout_enabled` off
	/// are not counted, and an administrator's lockout is never changed.
	///
	/// Returns `true` if the user is now locked out, for whatever reason.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::UserNotFound`] if the user no longer exists, or a store error.
	fn access_failed(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<bool, IdentityError<Self::StoreError>>> + Send;

	/// Clears the failure count and any lockout caused by failed sign-ins.
	///
	/// An administrator's lockout stays: use [`Self::set_lockout_end`] to lift it. With two-factor on,
	/// call this after the second step succeeds, because a password alone does not clear the count.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::UserNotFound`] if the user no longer exists, or a store error.
	fn reset_access_failed_count(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Checks if the user is locked out.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `true` if the user is locked out, or `false` otherwise.
	fn is_locked_out(&self, user: &UserAccount<TId>) -> bool;

	/// Chooses whether failed sign-ins can lock the user out.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `enabled` - `true` to enable lockout, `false` to disable.
	///
	/// # Returns
	///
	/// `Ok(())` if the operation succeeds, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the operation fails.
	fn set_lockout_enabled(
		&self,
		user: &mut UserAccount<TId>,
		enabled: bool,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Locks the user out until `lockout_end`, as an administrator's decision.
	///
	/// The time is in **seconds** since the Unix epoch. `Some(i64::MAX)` locks permanently, and a time
	/// in the past locks nobody. It applies even if lockout is turned off for the user or in the
	/// options. `None` lifts every lockout, including one caused by failed sign-ins.
	///
	/// `Some` renews both stamps. That ends every session and pending password reset for good, also
	/// once the lockout is over, and copies of the user loaded earlier can no longer be saved. The
	/// same goes for `user` if it holds changes that are not saved yet.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::UserNotFound`] if the user no longer exists, or a store error. It
	/// works from an outdated copy of the user, because a lockout must not depend on other changes.
	fn set_lockout_end(
		&self,
		user: &mut UserAccount<TId>,
		lockout_end: Option<i64>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Reports whether the user has a password hash.
	fn has_password(&self, user: &UserAccount<TId>) -> bool;

	/// Adds a password to a user that does not already have one.
	fn add_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Changes the username and updates its normalized lookup value. A new name ends every session and
	/// pending token of the user.
	fn set_user_name(
		&self,
		user: &mut UserAccount<TId>,
		user_name: Option<&str>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;
}
