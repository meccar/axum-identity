use argon2::{
	Algorithm, Argon2, Params, PasswordHash, PasswordHasher as ArgonPasswordHasher,
	PasswordVerifier, Version, password_hash::SaltString,
};
use serde::{Deserialize, Serialize};

use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

/// OWASP-oriented Argon2id parameters for password hashing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
#[non_exhaustive]
pub struct Argon2Options {
	pub memory_kib: u32,
	pub iterations: u32,
	pub parallelism: u32,
	pub salt_len: usize,
	pub hash_len: Option<usize>,
}

impl Default for Argon2Options {
	fn default() -> Self {
		Self {
			memory_kib: 19 * 1024,
			iterations: 2,
			parallelism: 1,
			salt_len: 16,
			hash_len: None,
		}
	}
}

/// Argon2id password hasher that emits and accepts PHC strings.
#[derive(Debug, Clone)]
pub struct Argon2PasswordHasher {
	argon2: Argon2<'static>,
	options: Argon2Options,
}

impl Argon2PasswordHasher {
	/// Creates an Argon2id hasher.
	///
	/// # Errors
	/// Returns an error if the configured Argon2 parameters are invalid.
	pub fn new(options: Argon2Options) -> Result<Self, String> {
		let params = Params::new(
			options.memory_kib,
			options.iterations,
			options.parallelism,
			options.hash_len,
		)
		.map_err(|error| error.to_string())?;
		Ok(Self {
			argon2: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
			options,
		})
	}

	/// Refuses a hash that this hasher cannot check, but not faster than a wrong password: that
	/// would show that the user exists.
	fn refuse_unknown_format(&self, password: &str) -> Result<PasswordVerificationResult, String> {
		self.hash_password(password)?;
		Ok(PasswordVerificationResult::Failed)
	}

	fn parameters_match(&self, hash: &PasswordHash<'_>) -> bool {
		let Some(memory) = hash
			.params
			.get("m")
			.and_then(|value| value.as_str().parse::<u32>().ok())
		else {
			return false;
		};
		let Some(iterations) = hash
			.params
			.get("t")
			.and_then(|value| value.as_str().parse::<u32>().ok())
		else {
			return false;
		};
		let Some(parallelism) = hash
			.params
			.get("p")
			.and_then(|value| value.as_str().parse::<u32>().ok())
		else {
			return false;
		};
		memory == self.options.memory_kib
			&& iterations == self.options.iterations
			&& parallelism == self.options.parallelism
	}
}

impl Default for Argon2PasswordHasher {
	fn default() -> Self {
		Self::new(Argon2Options::default()).unwrap_or_else(|_| Self {
			argon2: Argon2::default(),
			options: Argon2Options::default(),
		})
	}
}

impl PasswordHasher for Argon2PasswordHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
		self.argon2
			.hash_password(password.as_bytes(), &salt)
			.map(|hash| hash.to_string())
			.map_err(|error| error.to_string())
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		if password_hash.starts_with("$argon2id$") {
			let parsed = PasswordHash::new(password_hash).map_err(|error| error.to_string())?;
			// `argon2` calls this a wrong password.
			if parsed.salt.is_none() || parsed.hash.is_none() {
				return Err("the stored hash is incomplete".to_owned());
			}
			match self.argon2.verify_password(password.as_bytes(), &parsed) {
				Ok(()) => {}
				Err(argon2::password_hash::Error::Password) => {
					return Ok(PasswordVerificationResult::Failed);
				}
				// The hash is not valid.
				Err(error) => return Err(error.to_string()),
			}
			if self.parameters_match(&parsed) {
				Ok(PasswordVerificationResult::Success)
			} else {
				Ok(PasswordVerificationResult::SuccessRehashNeeded)
			}
		} else if password_hash.starts_with("$2") {
			#[cfg(feature = "bcrypt")]
			{
				if bcrypt::verify(password, password_hash).map_err(|error| error.to_string())? {
					Ok(PasswordVerificationResult::SuccessRehashNeeded)
				} else {
					Ok(PasswordVerificationResult::Failed)
				}
			}
			#[cfg(not(feature = "bcrypt"))]
			{
				self.refuse_unknown_format(password)
			}
		} else {
			self.refuse_unknown_format(password)
		}
	}
}

/// Generates an application token with a cryptographically secure random source.
///
/// # Errors
/// This function cannot fail because it reads random bytes from the operating system RNG.
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn generate_random_bytes(length: usize) -> Vec<u8> {
	use rand::RngCore;
	let mut bytes = vec![0_u8; length];
	rand::rng().fill_bytes(&mut bytes);
	bytes
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn argon2_hash_and_verify() {
		let hasher = Argon2PasswordHasher::default();
		let hash = hasher
			.hash_password("Strong1!Password")
			.expect("hash should succeed");
		assert_eq!(
			hasher
				.verify_password("Strong1!Password", &hash)
				.expect("verify should succeed"),
			PasswordVerificationResult::Success
		);
		assert_eq!(
			hasher
				.verify_password("wrong", &hash)
				.expect("verify should succeed"),
			PasswordVerificationResult::Failed
		);
	}

	#[test]
	fn changed_parameters_ask_for_a_rehash() {
		let options = Argon2Options {
			memory_kib: 16,
			iterations: 1,
			..Default::default()
		};
		let old = Argon2PasswordHasher::new(options.clone()).expect("valid options");
		let hash = old
			.hash_password("Strong1!Password")
			.expect("hash should succeed");
		let changes: [fn(&mut Argon2Options); 3] = [
			|options| options.memory_kib = 32,
			|options| options.iterations = 2,
			|options| options.parallelism = 2,
		];
		for change in changes {
			let mut options = options.clone();
			change(&mut options);
			let hasher = Argon2PasswordHasher::new(options).expect("valid options");
			let verify = |password| hasher.verify_password(password, &hash);
			let result = verify("Strong1!Password");
			assert_eq!(result, Ok(PasswordVerificationResult::SuccessRehashNeeded));
			assert_eq!(verify("wrong"), Ok(PasswordVerificationResult::Failed));
		}
	}

	#[test]
	fn a_damaged_hash_is_an_error() {
		let hasher = Argon2PasswordHasher::default();
		let hash = hasher.hash_password("Strong1!Password").expect("hash");
		let (without_digest, _) = hash.rsplit_once('$').expect("a digest");
		for damaged in ["$argon2id$v=19$broken", "$argon2id$", without_digest] {
			let result = hasher.verify_password("Strong1!Password", damaged);
			assert!(result.is_err(), "{damaged}: {result:?}");
		}
	}

	#[test]
	fn an_unknown_hash_is_not_refused_faster_than_a_wrong_password() {
		let hasher = Argon2PasswordHasher::default();
		let hash = hasher.hash_password("Strong1!Password").expect("hash");
		let fastest = |hash: &str| {
			let time = |_| {
				let start = std::time::Instant::now();
				let result = hasher.verify_password("wrong", hash);
				assert_eq!(result, Ok(PasswordVerificationResult::Failed));
				start.elapsed()
			};
			(0..5).map(time).min().expect("five runs")
		};
		let wrong = fastest(&hash);
		for unknown in ["", "plain", "$pbkdf2$1$abc"] {
			// Without the extra work it takes less than a thousandth.
			assert!(fastest(unknown) > wrong / 4, "{unknown}");
		}
	}

	#[test]
	fn invalid_parameters_are_rejected() {
		let options = Argon2Options {
			iterations: 0,
			..Default::default()
		};
		assert!(Argon2PasswordHasher::new(options).is_err());
	}

	#[test]
	fn hashes_are_salted() {
		let hasher = Argon2PasswordHasher::default();
		let hash = || {
			hasher
				.hash_password("Strong1!Password")
				.expect("hash should succeed")
		};
		assert_ne!(hash(), hash());
	}

	#[cfg(feature = "bcrypt")]
	#[test]
	fn bcrypt_hash_returns_rehash_needed() {
		let hasher = Argon2PasswordHasher::default();
		let bcrypt_hash = bcrypt::hash("Strong1!Password", 4).expect("bcrypt hash");
		assert_eq!(
			hasher
				.verify_password("Strong1!Password", &bcrypt_hash)
				.expect("verify should succeed"),
			PasswordVerificationResult::SuccessRehashNeeded
		);
		assert_eq!(
			hasher.verify_password("wrong", &bcrypt_hash),
			Ok(PasswordVerificationResult::Failed)
		);
	}
}
