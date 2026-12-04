pub trait PasswordHasher: Send + Sync {
	/// Hashes a plaintext password.
	///
	/// # Errors
	/// Returns an error if password hashing fails.
	fn hash_password(&self, password: &str) -> Result<String, String>;

	/// Verifies a plaintext password against a password hash.
	///
	/// # Errors
	/// Returns an error if password verification fails.
	fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String>;
}
