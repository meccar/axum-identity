/// The result of verifying a plaintext password against a stored hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerificationResult {
	/// The plaintext password does not match the stored hash.
	Failed,
	/// The plaintext password matches the stored hash.
	Success,
	/// The plaintext password matches, but the stored hash has an outdated algorithm or settings
	/// below the configured ones. Not for a hash that takes more work: replacing it would weaken it.
	SuccessRehashNeeded,
}

/// Hashes and verifies passwords without exposing password or hash values.
///
/// Both methods compute on the calling thread, which takes tens of milliseconds. Do not call them in
/// async code: the `_async` methods of [`IdentityManager`](crate::IdentityManager) run them
/// elsewhere, a limited number at a time.
pub trait PasswordHasher: Send + Sync {
	/// Says why this hasher cannot take the whole password into account. A new password is then
	/// refused with this reason, instead of being cut off. By default, every password will do.
	///
	/// # Errors
	/// Returns the reason, for the user to read.
	fn check_input(&self, _password: &str) -> Result<(), String> {
		Ok(())
	}

	/// Hashes a plaintext password.
	///
	/// # Errors
	/// Returns an error if the password cannot be hashed. It must accept every password that
	/// [`Self::check_input`] accepts.
	fn hash_password(&self, password: &str) -> Result<String, String>;

	/// Verifies a plaintext password against a stored password hash.
	///
	/// # Errors
	/// Returns an error if the stored hash is damaged or has a format that this hasher does not
	/// support, or if verification cannot run. Never put the hash or password in it. It may come at
	/// once: a sign-in hides it, and makes up for the time.
	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String>;
}
