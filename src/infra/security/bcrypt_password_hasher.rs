#[cfg(feature = "bcrypt")]
use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

/// Hashes passwords with bcrypt. Prefer [`Argon2PasswordHasher`](super::Argon2PasswordHasher), which
/// also accepts bcrypt hashes and replaces them at the next sign-in.
///
/// bcrypt reads only 72 bytes. A longer new password is refused, not cut off, and so is one with a
/// zero byte. Existing hashes of longer passwords keep working.
#[derive(Debug, Clone)]
pub struct BcryptPasswordHasher {
	#[cfg_attr(not(feature = "bcrypt"), allow(dead_code))]
	cost: u32,
}

impl BcryptPasswordHasher {
	/// The highest cost of [`Self::new`], and of a stored hash.
	const MAX_COST: u32 = 16;

	/// The cost of [`Self::default`].
	pub const DEFAULT_COST: u32 = 12;

	/// Creates a hasher. Each step of `cost` doubles the time. At the next sign-in, hashes with a lower
	/// cost are replaced, and those with a higher one stay. A stored hash with a cost over 16 is an error:
	/// one guess would keep a processor busy for many seconds.
	///
	/// # Errors
	/// Returns an error unless `cost` is from 10, the least that OWASP accepts, to 16, which takes
	/// several seconds.
	pub fn new(cost: u32) -> Result<Self, String> {
		if (10..=Self::MAX_COST).contains(&cost) {
			Ok(Self { cost })
		} else {
			Err(format!(
				"bcrypt cost is {cost}, but has to be from 10 to 16"
			))
		}
	}
}

#[cfg(feature = "bcrypt")]
impl BcryptPasswordHasher {
	/// The cost of a stored hash, unless it is over the limit.
	fn cost_of(password_hash: &str) -> Result<u32, String> {
		let parts: bcrypt::HashParts = password_hash
			.parse()
			.map_err(|error: bcrypt::BcryptError| error.to_string())?;
		let cost = parts.get_cost();
		if cost > Self::MAX_COST {
			return Err(format!(
				"bcrypt cost of the stored hash is {cost}, but may be at most {}",
				Self::MAX_COST
			));
		}
		Ok(cost)
	}

	/// Checks a password against a stored hash, and returns its cost if it is right. Computes nothing
	/// for a hash over the limit.
	pub(super) fn verify(password: &str, password_hash: &str) -> Result<Option<u32>, String> {
		let cost = Self::cost_of(password_hash)?;
		let matches = bcrypt::verify(password, password_hash).map_err(|error| error.to_string())?;
		Ok(matches.then_some(cost))
	}
}

impl Default for BcryptPasswordHasher {
	fn default() -> Self {
		Self {
			cost: Self::DEFAULT_COST,
		}
	}
}

#[cfg(feature = "bcrypt")]
impl PasswordHasher for BcryptPasswordHasher {
	fn check_input(&self, password: &str) -> Result<(), String> {
		if password.len() > 72 {
			Err("password must not be longer than 72 bytes".to_owned())
		} else if password.contains('\0') {
			// bcrypt repeats a password with a zero byte after each copy, so `a` equals `a\0a`.
			Err("password must not contain a zero byte".to_owned())
		} else {
			Ok(())
		}
	}

	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.check_input(password)?;
		bcrypt::hash(password, self.cost).map_err(|error| error.to_string())
	}

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		let Some(cost) = Self::verify(password, password_hash)? else {
			return Ok(PasswordVerificationResult::Failed);
		};
		if cost < self.cost && self.check_input(password).is_ok() {
			Ok(PasswordVerificationResult::SuccessRehashNeeded)
		} else {
			Ok(PasswordVerificationResult::Success)
		}
	}
}

#[cfg(all(test, feature = "bcrypt"))]
mod tests {
	use super::*;

	const PASSWORD: &str = "correct horse battery";

	#[test]
	fn only_a_lower_cost_asks_for_a_rehash() {
		let hasher = BcryptPasswordHasher { cost: 5 };
		for (cost, expected) in [
			(4, PasswordVerificationResult::SuccessRehashNeeded),
			(5, PasswordVerificationResult::Success),
			(6, PasswordVerificationResult::Success),
		] {
			let hash = bcrypt::hash(PASSWORD, cost).expect("hash");
			assert_eq!(
				hasher.verify_password(PASSWORD, &hash),
				Ok(expected),
				"{cost}"
			);
			let wrong = hasher.verify_password("wrong", &hash);
			assert_eq!(wrong, Ok(PasswordVerificationResult::Failed), "{cost}");
		}
		let hash = hasher.hash_password(PASSWORD).expect("hash");
		let result = hasher.verify_password(PASSWORD, &hash);
		assert_eq!(result, Ok(PasswordVerificationResult::Success));
	}

	#[test]
	fn a_damaged_or_foreign_hash_is_an_error() {
		let hasher = BcryptPasswordHasher { cost: 4 };
		for hash in [
			"",
			"plain",
			"$2b$04$short",
			"$argon2id$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA",
		] {
			assert!(hasher.verify_password(PASSWORD, hash).is_err(), "{hash}");
		}
	}

	#[test]
	fn unsafe_and_excessive_costs_are_rejected() {
		for cost in [0, 4, 9, 17, 31, u32::MAX] {
			assert!(BcryptPasswordHasher::new(cost).is_err(), "{cost}");
		}
		for cost in 10..=16 {
			assert_eq!(BcryptPasswordHasher::new(cost).expect("valid").cost, cost);
		}
	}

	/// The highest one of `new` has to work. It is not computed here, because it takes long.
	#[test]
	fn a_stored_hash_over_the_limit_is_an_error_and_not_computed() {
		let hash = bcrypt::hash(PASSWORD, 4).expect("hash");
		let with = |cost| hash.replace("$04$", cost);
		assert_eq!(BcryptPasswordHasher::cost_of(&with("$16$")), Ok(16));
		let hasher = BcryptPasswordHasher { cost: 4 };
		for cost in ["$17$", "$31$"] {
			let error = hasher.verify_password(PASSWORD, &with(cost));
			assert!(error.expect_err(cost).contains("at most 16"));
			let error = crate::Argon2PasswordHasher::default().verify_password("a", &with(cost));
			assert!(error.expect_err(cost).contains("at most 16"));
		}
	}

	#[test]
	fn a_password_is_never_cut_off() {
		let hasher = BcryptPasswordHasher { cost: 4 };
		let longest = "\u{e9}".repeat(36);
		let hash = hasher.hash_password(&longest).expect("72 bytes fit");
		let result = hasher.verify_password(&longest, &hash);
		assert_eq!(result, Ok(PasswordVerificationResult::Success));
		for refused in [&*format!("{longest}a"), "a\0a"] {
			assert!(hasher.check_input(refused).is_err());
			assert!(hasher.hash_password(refused).is_err());
		}
		// Existing hashes of longer passwords still work. They are not renewed, because that would fail.
		let long = format!("{longest}and more");
		let old = bcrypt::hash(&long, 4).expect("hash");
		let hasher = BcryptPasswordHasher { cost: 5 };
		let result = hasher.verify_password(&long, &old);
		assert_eq!(result, Ok(PasswordVerificationResult::Success));
	}
}
