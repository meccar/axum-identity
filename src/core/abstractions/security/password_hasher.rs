/// The result of verifying a plaintext password against a stored hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerificationResult {
	/// The plaintext password does not match the stored hash.
	Failed,
	/// The plaintext password matches the stored hash.
	Success,
	/// The plaintext password matches, but the stored hash should be upgraded.
	SuccessRehashNeeded,
}

/// Hashes and verifies passwords without exposing password or hash values.
pub trait PasswordHasher: Send + Sync {
	/// Hashes a plaintext password.
	///
	/// # Errors
	/// Returns an error if the password cannot be hashed.
	fn hash_password(&self, password: &str) -> Result<String, String>;

	/// Verifies a plaintext password against a stored password hash.
	///
	/// # Errors
	/// Returns an error if the stored hash is invalid or verification cannot run.
	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String>;
}
