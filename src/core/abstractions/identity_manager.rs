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
	/// Returns [`IdentityError::InvalidPassword`] if the password does not meet the policy requirements.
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
	fn hash_password(&self, password: &str) -> Result<String, IdentityError<Self::StoreError>>;

	/// Creates a new user account.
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
	/// Returns an error if the password change fails.
	fn change_password(
		&self,
		user: &mut UserAccount<TId>,
		current_password: &str,
		new_password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Resets the password for the user using a token.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `token` - The password reset token.
	/// * `new_password` - The new plaintext password.
	///
	/// # Returns
	///
	/// `Ok(())` if the password is reset successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the password reset fails.
	fn reset_password(
		&self,
		user: &mut UserAccount<TId>,
		token: &str,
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

	/// Updates the user account with the current values.
	///
	/// # Arguments
	///
	/// * `user` - The user account to update.
	///
	/// # Returns
	///
	/// `Ok(())` if the account is updated successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the update fails.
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

	/// Sets the email address for the user.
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

	/// Confirms the user's email address.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `Ok(())` if the email is confirmed successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the email confirmation fails.
	fn confirm_email(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Sets the phone number for the user.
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

	/// Confirms the user's phone number.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `Ok(())` if the phone number is confirmed successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the phone number confirmation fails.
	fn confirm_phone_number(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Enables or disables two-factor authentication for the user.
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

	/// Increments the access failed count for the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `true` if the access failed count was incremented, or `false` if the user is not found.
	///
	/// # Errors
	///
	/// Returns an error if the operation fails.
	fn access_failed(
		&self,
		user: &mut UserAccount<TId>,
	) -> impl std::future::Future<Output = Result<bool, IdentityError<Self::StoreError>>> + Send;

	/// Resets the access failed count for the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	///
	/// # Returns
	///
	/// `Ok(())` if the access failed count is reset successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the reset fails.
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

	/// Enables or disables lockout for the user.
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

	/// Sets the lockout end time for the user.
	///
	/// # Arguments
	///
	/// * `user` - The user account.
	/// * `lockout_end` - The new lockout end time, or `None` to remove the lockout.
	///
	/// # Returns
	///
	/// `Ok(())` if the lockout end time is set successfully, or an error otherwise.
	///
	/// # Errors
	///
	/// Returns an error if the operation fails.
	fn set_lockout_end(
		&self,
		user: &mut UserAccount<TId>,
		lockout_end: Option<&str>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Reports whether the user has a password hash.
	fn has_password(&self, user: &UserAccount<TId>) -> bool;

	/// Adds a password to a user that does not already have one.
	fn add_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;

	/// Changes the username and updates its normalized lookup value.
	fn set_user_name(
		&self,
		user: &mut UserAccount<TId>,
		user_name: Option<&str>,
	) -> impl std::future::Future<Output = Result<(), IdentityError<Self::StoreError>>> + Send;
}
