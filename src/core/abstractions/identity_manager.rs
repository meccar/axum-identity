use crate::core::errors::IdentityError;

/// Defines the contract for identity management.
pub trait TIdentityManager: Send + Sync {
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
	/// `true` if the password matches the stored hash, or `false` otherwise.
	///
	/// # Errors
	///
	/// Returns [`IdentityError::PasswordHash`] if password verification fails.
	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<bool, IdentityError<Self::StoreError>>;
}
