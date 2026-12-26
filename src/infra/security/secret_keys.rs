use std::fmt;
use std::future::{Future, ready};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::core::abstractions::secret_protector::SecretProtector;
use crate::core::security_token::{hex, random_bytes};

const VERSION: &str = "v1";
const NONCE_LEN: usize = 24;

/// Encrypts secrets with XChaCha20-Poly1305 and keys that the application supplies.
///
/// A key is 32 random bytes, from [`Self::generate_key`] or for example `openssl rand -hex 32`.
/// **Keep it apart from the database and its backups, and back it up:** without it, every
/// authenticator is lost, and users need their recovery codes.
///
/// Each stored value names its key. To replace a key, make the new one the first and keep the old one
/// with [`Self::with_old_key`]: values change over when their owner next enters a code.
///
/// ```
/// use axum_identity::SecretKeys;
///
/// # fn load(_: &str) -> [u8; 32] { SecretKeys::generate_key() }
/// let keys = SecretKeys::new("2027", &load("2027"))?.with_old_key("2026", &load("2026"))?;
/// # Ok::<(), axum_identity::SecretKeyError>(())
/// ```
#[derive(Clone)]
pub struct SecretKeys {
	/// The first one encrypts.
	keys: Vec<(String, XChaCha20Poly1305)>,
}

/// Why [`SecretKeys`] failed. It never contains a key or a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SecretKeyError {
	#[error("the name of a key has 1 to 64 ASCII letters, digits, `-` and `_`: {0:?}")]
	InvalidName(String),
	#[error("two keys have the name {0:?}")]
	DuplicateName(String),
	#[error("a key of 32 equal bytes is not random")]
	WeakKey,
	#[error("there is no key {0:?}")]
	UnknownKey(String),
	/// The value was changed, belongs to someone else, or was encrypted with another key of the same
	/// name.
	#[error("the stored secret cannot be decrypted")]
	Damaged,
}

impl SecretKeys {
	/// Creates a key from the random numbers of the operating system. Do so once, and store it.
	///
	/// # Panics
	/// Panics if the operating system cannot supply random bytes. There is no safe way to go on.
	#[must_use]
	pub fn generate_key() -> [u8; 32] {
		random_bytes()
	}

	/// # Errors
	/// Returns an error for a name that cannot be stored, or a key that is obviously not random.
	pub fn new(name: &str, key: &[u8; 32]) -> Result<Self, SecretKeyError> {
		Self { keys: Vec::new() }.with_old_key(name, key)
	}

	/// Adds a key that only decrypts.
	///
	/// # Errors
	/// The same as [`Self::new`], or an error if the name is taken.
	pub fn with_old_key(mut self, name: &str, key: &[u8; 32]) -> Result<Self, SecretKeyError> {
		let valid = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
		if name.is_empty() || name.len() > 64 || !name.bytes().all(valid) {
			return Err(SecretKeyError::InvalidName(name.to_owned()));
		}
		if self.keys.iter().any(|(other, _)| other == name) {
			return Err(SecretKeyError::DuplicateName(name.to_owned()));
		}
		if key.iter().all(|byte| *byte == key[0]) {
			return Err(SecretKeyError::WeakKey);
		}
		let cipher = XChaCha20Poly1305::new(key.into());
		self.keys.push((name.to_owned(), cipher));
		Ok(self)
	}

	fn encrypt(&self, context: &[u8], plain: &[u8]) -> Result<String, SecretKeyError> {
		// There is always a first key: `new` adds it or fails.
		let (name, cipher) = &self.keys[0];
		let mut nonce = [0; NONCE_LEN];
		nonce.copy_from_slice(&random_bytes()[..NONCE_LEN]);
		let payload = Payload {
			msg: plain,
			aad: context,
		};
		let sealed = cipher
			.encrypt(&XNonce::from(nonce), payload)
			.map_err(|_| SecretKeyError::Damaged)?;
		Ok(format!("{VERSION}.{name}.{}{}", hex(&nonce), hex(&sealed)))
	}

	fn decrypt(&self, context: &[u8], stored: &str) -> Result<Vec<u8>, SecretKeyError> {
		let mut parts = stored.splitn(3, '.');
		let (Some(VERSION), Some(name), Some(sealed)) = (parts.next(), parts.next(), parts.next())
		else {
			return Err(SecretKeyError::Damaged);
		};
		let Some((_, cipher)) = self.keys.iter().find(|(other, _)| other == name) else {
			return Err(SecretKeyError::UnknownKey(name.to_owned()));
		};
		let sealed = unhex(sealed).ok_or(SecretKeyError::Damaged)?;
		let Some((nonce, sealed)) = sealed.split_first_chunk::<NONCE_LEN>() else {
			return Err(SecretKeyError::Damaged);
		};
		let payload = Payload {
			msg: sealed,
			aad: context,
		};
		cipher
			.decrypt(&XNonce::from(*nonce), payload)
			.map_err(|_| SecretKeyError::Damaged)
	}
}

fn unhex(text: &str) -> Option<Vec<u8>> {
	let digit = |byte: u8| char::from(byte).to_digit(16);
	let (pairs, rest) = text.as_bytes().as_chunks::<2>();
	if !rest.is_empty() {
		return None;
	}
	pairs
		.iter()
		.map(|[high, low]| u8::try_from(digit(*high)? * 16 + digit(*low)?).ok())
		.collect()
}

/// Shows the names of the keys only.
impl fmt::Debug for SecretKeys {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let names = self.keys.iter().map(|(name, _)| name);
		f.write_str("SecretKeys")?;
		f.debug_list().entries(names).finish()
	}
}

impl SecretProtector for SecretKeys {
	type Error = SecretKeyError;

	fn protect(
		&self,
		context: &[u8],
		plain: &[u8],
	) -> impl Future<Output = Result<String, SecretKeyError>> + Send {
		ready(self.encrypt(context, plain))
	}

	fn unprotect(
		&self,
		context: &[u8],
		stored: &str,
	) -> impl Future<Output = Result<Vec<u8>, SecretKeyError>> + Send {
		ready(self.decrypt(context, stored))
	}

	fn is_outdated(&self, stored: &str) -> bool {
		stored.split('.').nth(1) != Some(self.keys[0].0.as_str())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn key(first: u8) -> [u8; 32] {
		let mut key = [7; 32];
		key[0] = first;
		key
	}

	#[test]
	fn a_value_opens_only_unchanged_with_its_key_and_context() {
		let keys = SecretKeys::new("a", &key(1)).unwrap();
		let stored = keys.encrypt(b"alice", b"secret").unwrap();
		assert_ne!(stored, keys.encrypt(b"alice", b"secret").unwrap());
		assert_eq!(keys.decrypt(b"alice", &stored).unwrap(), b"secret");
		assert_eq!(keys.decrypt(b"bob", &stored), Err(SecretKeyError::Damaged));
		let same_name = SecretKeys::new("a", &key(2)).unwrap();
		assert_eq!(
			same_name.decrypt(b"alice", &stored),
			Err(SecretKeyError::Damaged)
		);
		let other = SecretKeys::new("b", &key(1)).unwrap();
		assert_eq!(
			other.decrypt(b"alice", &stored),
			Err(SecretKeyError::UnknownKey("a".into()))
		);
		for i in 0..stored.len() {
			let mut changed = stored.clone().into_bytes();
			changed[i] = if changed[i] == b'0' { b'1' } else { b'0' };
			let changed = String::from_utf8(changed).unwrap();
			assert!(keys.decrypt(b"alice", &changed).is_err(), "{i}");
			assert!(keys.decrypt(b"alice", &stored[..i]).is_err(), "{i}");
		}
	}

	#[test]
	fn a_key_can_be_replaced() {
		let old = SecretKeys::new("old", &key(1)).unwrap();
		let stored = old.encrypt(b"alice", b"secret").unwrap();
		assert!(!old.is_outdated(&stored));
		let both = SecretKeys::new("new", &key(2)).unwrap();
		let both = both.with_old_key("old", &key(1)).unwrap();
		assert!(both.is_outdated(&stored));
		assert_eq!(both.decrypt(b"alice", &stored).unwrap(), b"secret");
		let renewed = both.encrypt(b"alice", b"secret").unwrap();
		assert!(!both.is_outdated(&renewed));
		assert!(old.decrypt(b"alice", &renewed).is_err());
	}

	#[test]
	fn bad_keys_are_refused_and_none_is_printed() {
		for name in ["", "a.b", "\u{e9}", &"a".repeat(65)] {
			assert_eq!(
				SecretKeys::new(name, &key(1)).unwrap_err(),
				SecretKeyError::InvalidName(name.into())
			);
		}
		assert_eq!(
			SecretKeys::new("a", &[0; 32]).unwrap_err(),
			SecretKeyError::WeakKey
		);
		let keys = SecretKeys::new("a", &key(1)).unwrap();
		assert_eq!(format!("{keys:?}"), "SecretKeys[\"a\"]");
		assert_eq!(
			keys.with_old_key("a", &key(2)).unwrap_err(),
			SecretKeyError::DuplicateName("a".into())
		);
	}
}
