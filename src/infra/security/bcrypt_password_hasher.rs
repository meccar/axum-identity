#[allow(unused_imports)]
use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

/// A bcrypt password hasher retained for backward-compatible verification.
#[derive(Debug, Clone, Default)]
pub struct BcryptPasswordHasher;

#[cfg(feature = "bcrypt")]
impl PasswordHasher for BcryptPasswordHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|error| error.to_string())
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		if bcrypt::verify(password, password_hash).map_err(|error| error.to_string())? {
			Ok(PasswordVerificationResult::SuccessRehashNeeded)
		} else {
			Ok(PasswordVerificationResult::Failed)
		}
	}
}
