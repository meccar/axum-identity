#[allow(unused_imports)]
use crate::core::abstractions::security::PasswordHasher;

#[derive(Debug, Clone, Default)]
pub struct BcryptPasswordHasher;

#[cfg(feature = "bcrypt")]
impl PasswordHasher for BcryptPasswordHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|error| error.to_string())
	}

	fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String> {
		bcrypt::verify(password, password_hash).map_err(|error| error.to_string())
	}
}
