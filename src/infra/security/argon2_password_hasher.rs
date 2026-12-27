use argon2::{
	Algorithm, Argon2, Params, PasswordHash, PasswordHasher as ArgonPasswordHasher,
	PasswordVerifier, Version, password_hash::SaltString,
};
use rand::TryRngCore;
use serde::{Deserialize, Serialize};

use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

/// Argon2id settings. [`Argon2PasswordHasher::new`] checks them.
///
/// The defaults are the ones OWASP recommends. Raise `memory_kib` first, as far as the machine allows
/// for `HashingOptions::max_concurrent` hashes at once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Argon2Options {
	/// 7 MiB to 1 GiB, in KiB.
	pub memory_kib: u32,
	/// 1 to 64. With less memory more are needed: `memory_kib` times `iterations` has to be 35,840 or
	/// more, as in every combination that OWASP recommends, and 4,194,304 or less.
	pub iterations: u32,
	/// 1 to 16.
	pub parallelism: u32,
	/// 16 to 48 random bytes.
	pub salt_len: usize,
	/// 16 to 64 bytes. `None` means 32.
	pub hash_len: Option<usize>,
}

const DEFAULT_HASH_LEN: usize = 32;

/// In KiB, for new and for stored hashes.
const MAX_MEMORY: u64 = 1024 * 1024;
/// Memory times iterations, which is what the time depends on.
const MAX_WORK: u64 = 4 * 1024 * 1024;

impl Argon2Options {
	fn hash_len(&self) -> usize {
		self.hash_len.unwrap_or(DEFAULT_HASH_LEN)
	}

	fn check(&self) -> Result<(), String> {
		let work = u64::from(self.memory_kib) * u64::from(self.iterations);
		for (name, value, range) in [
			(
				"memory_kib",
				u64::from(self.memory_kib),
				7 * 1024..=MAX_MEMORY,
			),
			("iterations", u64::from(self.iterations), 1..=64),
			("parallelism", u64::from(self.parallelism), 1..=16),
			("salt_len", self.salt_len as u64, 16..=48),
			("hash_len", self.hash_len() as u64, 16..=64),
			("memory_kib times iterations", work, 35 * 1024..=MAX_WORK),
		] {
			if !range.contains(&value) {
				return Err(format!(
					"Argon2 {name} is {value}, but has to be from {} to {}",
					range.start(),
					range.end()
				));
			}
		}
		Ok(())
	}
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
///
/// A stored hash is checked with the settings it contains, unless they would take more than the most
/// that [`Argon2Options`] allows: more than 1 GiB, or `memory_kib` times `iterations` over 4,194,304.
/// Such a hash is an error, because a few guesses at its owner could exhaust the machine. For bcrypt,
/// the most is a cost of 16.
#[derive(Debug, Clone)]
pub struct Argon2PasswordHasher {
	argon2: Argon2<'static>,
	options: Argon2Options,
}

impl Argon2PasswordHasher {
	/// Creates an Argon2id hasher.
	///
	/// # Errors
	/// Returns an error if the settings are too weak, or so high that a few sign-ins could exhaust the
	/// machine. [`Argon2Options`] has the limits. Settings are never adjusted silently.
	pub fn new(options: Argon2Options) -> Result<Self, String> {
		options.check()?;
		Self::unchecked(options)
	}

	fn unchecked(options: Argon2Options) -> Result<Self, String> {
		let params = Params::new(
			options.memory_kib,
			options.iterations,
			options.parallelism,
			Some(options.hash_len()),
		)
		.map_err(|error| error.to_string())?;
		Ok(Self {
			argon2: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
			options,
		})
	}

	/// Refuses a stored hash that would take more than any that [`Self::new`] allows. Iterations and
	/// parallelism have no limit of their own: by themselves, they cost nothing.
	fn check_cost(hash: &PasswordHash<'_>) -> Result<(), String> {
		let params = Params::try_from(hash).map_err(|error| error.to_string())?;
		let memory = u64::from(params.m_cost());
		let work = memory * u64::from(params.t_cost());
		if memory > MAX_MEMORY || work > MAX_WORK {
			return Err(format!(
				"the stored hash takes {memory} KiB and {} iterations, which is too much",
				params.t_cost()
			));
		}
		Ok(())
	}

	/// Whether a new hash would be no stronger. What counts is the memory, and the total work: a hash
	/// with much more memory and fewer iterations stays. Parallelism alone makes no hash stronger.
	fn is_strong_enough(&self, hash: &PasswordHash<'_>) -> bool {
		let setting = |name| hash.params.get(name).and_then(|value| value.decimal().ok());
		let memory_kib = setting("m").unwrap_or(0);
		let work = u64::from(memory_kib) * u64::from(setting("t").unwrap_or(0));
		let mut salt = [0; 64];
		let salt_len = hash
			.salt
			.and_then(|encoded| encoded.decode_b64(&mut salt).ok())
			.map_or(0, <[u8]>::len);
		hash.version == Some(Version::V0x13.into())
			&& memory_kib >= self.options.memory_kib
			&& work >= u64::from(self.options.memory_kib) * u64::from(self.options.iterations)
			&& salt_len >= self.options.salt_len
			&& hash
				.hash
				.is_some_and(|hash| hash.len() >= self.options.hash_len())
	}
}

impl Default for Argon2PasswordHasher {
	fn default() -> Self {
		// A unit test creates one, so this cannot fail later. Falling back to something else would hide
		// a mistake.
		Self::new(Argon2Options::default()).expect("the default settings are valid")
	}
}

impl PasswordHasher for Argon2PasswordHasher {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		let mut salt = vec![0; self.options.salt_len];
		rand::rngs::OsRng
			.try_fill_bytes(&mut salt)
			.map_err(|error| error.to_string())?;
		let salt = SaltString::encode_b64(&salt).map_err(|error| error.to_string())?;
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
			Self::check_cost(&parsed)?;
			match self.argon2.verify_password(password.as_bytes(), &parsed) {
				Ok(()) => {}
				Err(argon2::password_hash::Error::Password) => {
					return Ok(PasswordVerificationResult::Failed);
				}
				// The hash is not valid.
				Err(error) => return Err(error.to_string()),
			}
			if self.is_strong_enough(&parsed) {
				Ok(PasswordVerificationResult::Success)
			} else {
				Ok(PasswordVerificationResult::SuccessRehashNeeded)
			}
		} else if password_hash.starts_with("$2") {
			#[cfg(feature = "bcrypt")]
			{
				use super::BcryptPasswordHasher as Bcrypt;
				if Bcrypt::verify(password, password_hash)?.is_none() {
					Ok(PasswordVerificationResult::Failed)
				} else if Bcrypt::default().check_input(password).is_ok() {
					Ok(PasswordVerificationResult::SuccessRehashNeeded)
				} else {
					// bcrypt has not looked at all of it. A new hash would, and could make a mistyped
					// password the only valid one.
					Ok(PasswordVerificationResult::Success)
				}
			}
			#[cfg(not(feature = "bcrypt"))]
			{
				Err("the stored hash is a bcrypt hash, which needs the feature `bcrypt`".to_owned())
			}
		} else {
			Err("the stored hash has an unsupported format".to_owned())
		}
	}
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
	fn a_hash_below_any_setting_asks_for_a_rehash() {
		let options = Argon2Options {
			memory_kib: 16,
			iterations: 1,
			..Default::default()
		};
		let old = Argon2PasswordHasher::unchecked(options.clone()).expect("valid options");
		let hash = old
			.hash_password("Strong1!Password")
			.expect("hash should succeed");
		let changes: [fn(&mut Argon2Options); 4] = [
			|options| options.memory_kib = 32,
			|options| options.iterations = 2,
			|options| options.salt_len = 17,
			|options| options.hash_len = Some(33),
		];
		for change in changes {
			let mut options = options.clone();
			change(&mut options);
			let hasher = Argon2PasswordHasher::unchecked(options).expect("valid options");
			let verify = |password| hasher.verify_password(password, &hash);
			let result = verify("Strong1!Password");
			assert_eq!(result, Ok(PasswordVerificationResult::SuccessRehashNeeded));
			assert_eq!(verify("wrong"), Ok(PasswordVerificationResult::Failed));
			// The other way round, a rehash would weaken it.
			let strong = hasher.hash_password("Strong1!Password").expect("hash");
			let result = old.verify_password("Strong1!Password", &strong);
			assert_eq!(result, Ok(PasswordVerificationResult::Success));
		}
		let result = old.verify_password("Strong1!Password", &hash);
		assert_eq!(result, Ok(PasswordVerificationResult::Success));
	}

	#[test]
	fn a_mix_of_settings_is_replaced_only_if_that_is_stronger() {
		let with = |memory_kib, iterations, parallelism| {
			Argon2PasswordHasher::unchecked(Argon2Options {
				memory_kib,
				iterations,
				parallelism,
				..Default::default()
			})
			.expect("valid options")
		};
		let hasher = with(64, 2, 2);
		for (old, expected) in [
			(with(128, 1, 1), PasswordVerificationResult::Success),
			(with(64, 2, 1), PasswordVerificationResult::Success),
			(
				with(127, 1, 1),
				PasswordVerificationResult::SuccessRehashNeeded,
			),
			(
				with(32, 8, 2),
				PasswordVerificationResult::SuccessRehashNeeded,
			),
		] {
			let hash = old.hash_password("a").expect("hash");
			assert_eq!(hasher.verify_password("a", &hash), Ok(expected), "{hash}");
		}
	}

	/// Version 0x10 of Argon2 is older and weaker.
	#[test]
	fn an_old_version_asks_for_a_rehash() {
		let options = Argon2Options {
			memory_kib: 16,
			iterations: 1,
			..Default::default()
		};
		let hasher = Argon2PasswordHasher::unchecked(options).expect("valid options");
		let params = Params::new(16, 1, 1, Some(32)).expect("params");
		let old = Argon2::new(Algorithm::Argon2id, Version::V0x10, params);
		let salt = SaltString::encode_b64(&[7; 16]).expect("salt");
		let hash = ArgonPasswordHasher::hash_password(&old, b"password", &salt).expect("hash");
		let result = hasher.verify_password("password", &hash.to_string());
		assert_eq!(result, Ok(PasswordVerificationResult::SuccessRehashNeeded));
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

	/// Everything that `new` allows has to work. Not computed here, because it takes long.
	#[test]
	fn a_stored_hash_that_takes_too_much_is_an_error_and_not_computed() {
		let hash = |settings: &str| {
			format!("$argon2id$v=19${settings}$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA")
		};
		let check = |settings: &str| {
			Argon2PasswordHasher::check_cost(&PasswordHash::new(&hash(settings)).expect("a hash"))
		};
		for allowed in [
			"m=1048576,t=4,p=16",
			"m=65536,t=64,p=1",
			// Of others, and cheap: much of what is counted, but little work.
			"m=8,t=524288,p=1",
			"m=4096,t=100,p=64",
		] {
			assert_eq!(check(allowed), Ok(()), "{allowed}");
		}
		let hasher = Argon2PasswordHasher::default();
		for refused in [
			"m=1048577,t=1,p=1",
			"m=1048576,t=5,p=1",
			"m=8,t=524289,p=1",
			"m=8,t=4294967295,p=1",
			"m=4294967295,t=4294967295,p=1",
			"m=4294967295,t=1,p=16777215",
		] {
			let error = hasher.verify_password("a", &hash(refused));
			assert!(error.expect_err(refused).contains("too much"), "{refused}");
		}
	}

	/// Whoever must not learn of it, such as a sign-in, has to hide it.
	#[test]
	fn an_unsupported_hash_is_an_error() {
		let hasher = Argon2PasswordHasher::default();
		for unknown in [
			"",
			"plain",
			"$pbkdf2$1$abc",
			"$argon2i$v=19$m=16,t=1,p=1$YQ$YQ",
		] {
			let error = hasher.verify_password("Strong1!Password", unknown);
			let error = error.expect_err(unknown);
			assert!(unknown.is_empty() || !error.contains(unknown), "{error}");
		}
	}

	#[cfg(not(feature = "bcrypt"))]
	#[test]
	fn a_bcrypt_hash_without_the_feature_is_an_error_that_names_it() {
		let hash = "$2b$04$abcdefghijklmnopqrstuuXzxA8NQbUiTFr8.Yk2G3ZKnvDFUcLTa";
		let error = Argon2PasswordHasher::default().verify_password("a", hash);
		assert!(error.expect_err("no feature").contains("`bcrypt`"));
	}

	fn with(change: impl Fn(&mut Argon2Options)) -> Result<Argon2PasswordHasher, String> {
		let mut options = Argon2Options::default();
		change(&mut options);
		Argon2PasswordHasher::new(options)
	}

	#[test]
	fn weak_and_excessive_settings_are_rejected() {
		type Change = fn(&mut Argon2Options);
		let rejected: [(&str, Change); 16] = [
			("memory_kib", |o| (o.memory_kib, o.iterations) = (7167, 64)),
			("memory_kib", |o| o.memory_kib = 0),
			("memory_kib", |o| {
				(o.memory_kib, o.iterations) = (1_048_577, 1);
			}),
			("memory_kib", |o| o.memory_kib = u32::MAX),
			("iterations", |o| o.iterations = 0),
			("iterations", |o| (o.memory_kib, o.iterations) = (7168, 65)),
			("iterations", |o| o.iterations = u32::MAX),
			("parallelism", |o| o.parallelism = 0),
			("parallelism", |o| o.parallelism = 17),
			("salt_len", |o| o.salt_len = 15),
			("salt_len", |o| o.salt_len = 49),
			("hash_len", |o| o.hash_len = Some(15)),
			("hash_len", |o| o.hash_len = Some(65)),
			// Each value is allowed, but not together.
			("times", |o| o.iterations = 1),
			("times", |o| (o.memory_kib, o.iterations) = (7168, 4)),
			("times", |o| (o.memory_kib, o.iterations) = (1024 * 1024, 5)),
		];
		for (index, (name, change)) in rejected.into_iter().enumerate() {
			let error = with(change).expect_err(name);
			assert!(error.contains(name), "{index}: {error}");
		}
	}

	/// The limits themselves, and every combination that OWASP recommends.
	#[test]
	fn recommended_settings_are_accepted() {
		for (memory, iterations) in [
			(47_104, 1),
			(19_456, 2),
			(12_288, 3),
			(9_216, 4),
			(7_168, 5),
			(65_536, 64),
			(1_048_576, 4),
		] {
			let result = with(|o| (o.memory_kib, o.iterations) = (memory, iterations));
			assert!(result.is_ok(), "{memory} {iterations}: {result:?}");
		}
		for (salt, hash) in [(16, 16), (48, 64)] {
			let result = with(|o| (o.salt_len, o.hash_len) = (salt, Some(hash)));
			assert!(result.is_ok(), "{salt} {hash}: {result:?}");
		}
	}

	#[test]
	fn the_lengths_of_salt_and_hash_take_effect() {
		let hasher = with(|o| (o.salt_len, o.hash_len) = (48, Some(64))).expect("valid options");
		let hash = hasher.hash_password("a").expect("hash");
		let parsed = PasswordHash::new(&hash).expect("a PHC string");
		let mut salt = [0; 64];
		let salt = parsed.salt.expect("salt").decode_b64(&mut salt);
		assert_eq!(salt.expect("base64").len(), 48);
		assert_eq!(parsed.hash.expect("hash").len(), 64);
		let result = hasher.verify_password("a", &hash);
		assert_eq!(result, Ok(PasswordVerificationResult::Success));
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
	fn a_password_that_bcrypt_did_not_read_to_the_end_is_not_hashed_again() {
		let hasher = Argon2PasswordHasher::default();
		let long = "x".repeat(80);
		let hash = bcrypt::hash(&long, 4).expect("bcrypt hash");
		let mistyped = format!("{}y", &long[..79]);
		let zero = bcrypt::hash("a", 4).expect("bcrypt hash");
		for (password, hash) in [(&long, &hash), (&mistyped, &hash), (&"a\0a".into(), &zero)] {
			let result = hasher.verify_password(password, hash);
			assert_eq!(result, Ok(PasswordVerificationResult::Success));
		}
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
