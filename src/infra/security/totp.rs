//! The codes of authenticator apps (TOTP, RFC 6238): SHA-1, 6 digits, 30 seconds. Some apps silently
//! ignore any other setting.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::core::security_token::random_bytes;

/// How many seconds a code is shown.
pub const STEP_SECS: i64 = 30;

/// 160 bits, as RFC 4226 recommends.
const SECRET_LEN: usize = 20;

pub(crate) fn generate_secret() -> Vec<u8> {
	random_bytes()[..SECRET_LEN].to_vec()
}

/// How long is what stands in front of a new secret while it is being set up, and stays there.
pub(crate) const PREFIX_LEN: usize = 32;

/// The secret in a stored value. Only a value as long as those of this version has a prefix. Any other
/// is a secret as it is: from an older version, or from an import of the host, of whatever length.
pub(crate) fn without_prefix(mut value: Vec<u8>) -> Vec<u8> {
	if value.len() == PREFIX_LEN + SECRET_LEN {
		value.drain(..PREFIX_LEN);
	}
	value
}

/// The number of the period of 30 seconds that a time is in, in seconds since the Unix epoch.
#[must_use]
pub const fn step_at(seconds: i64) -> i64 {
	seconds.div_euclid(STEP_SECS)
}

/// The code that an app shows in one step. For tests of an application: managers check codes
/// themselves.
#[must_use]
pub fn code_at(secret: &[u8], step: i64) -> String {
	// Infallible: HMAC takes a key of any length.
	let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(secret) else {
		unreachable!("HMAC takes a key of any length")
	};
	mac.update(&step.to_be_bytes());
	let hash = mac.finalize().into_bytes();
	let offset = usize::from(hash[19] & 0xf);
	let number = u32::from_be_bytes([
		hash[offset] & 0x7f,
		hash[offset + 1],
		hash[offset + 2],
		hash[offset + 3],
	]);
	format!("{:06}", number % 1_000_000)
}

/// The step whose code was entered, if it is the current one or one next to it: clocks differ, and
/// typing takes time. Compares with all three, whatever matches.
pub(crate) fn matching_step(secret: &[u8], code: &str, now: i64) -> Option<i64> {
	let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
	let current = step_at(now);
	(current - 1..=current + 1)
		.filter(|step| bool::from(code_at(secret, *step).as_bytes().ct_eq(code.as_bytes())))
		// The last one, or a code that by chance belongs to two steps could be used twice.
		.fold(None, |_, step| Some(step))
}

/// Base32 without padding (RFC 4648), as apps expect a secret.
pub(crate) fn base32(bytes: &[u8]) -> String {
	const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
	for chunk in bytes.chunks(5) {
		let mut block = [0; 8];
		block[3..3 + chunk.len()].copy_from_slice(chunk);
		let bits = u64::from_be_bytes(block);
		for i in 0..(chunk.len() * 8).div_ceil(5) {
			let index = (bits >> (35 - 5 * i)) & 31;
			text.push(char::from(ALPHABET[usize::from(index.to_le_bytes()[0])]));
		}
	}
	text
}

/// The link that a QR code for an app contains. It holds the secret.
pub(crate) fn link(issuer: &str, account: &str, secret: &[u8]) -> String {
	let (issuer, account) = (percent_encode(issuer), percent_encode(account));
	let secret = base32(secret);
	format!(
		"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}\
		 &algorithm=SHA1&digits=6&period={STEP_SECS}"
	)
}

fn percent_encode(text: &str) -> String {
	use std::fmt::Write;
	text.bytes().fold(String::new(), |mut encoded, byte| {
		if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
			encoded.push(char::from(byte));
		} else {
			let _ = write!(encoded, "%{byte:02X}");
		}
		encoded
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Appendix B of RFC 6238, for SHA-1. It shows 8 digits, of which these are the last 6.
	#[test]
	fn codes_are_those_of_rfc_6238() {
		for (seconds, code) in [
			(59, "287082"),
			(1_111_111_109, "081804"),
			(1_111_111_111, "050471"),
			(1_234_567_890, "005924"),
			(2_000_000_000, "279037"),
			(20_000_000_000, "353130"),
		] {
			assert_eq!(code_at(b"12345678901234567890", step_at(seconds)), code);
		}
	}

	#[test]
	fn only_the_steps_next_to_now_match() {
		let secret = generate_secret();
		assert_eq!(secret.len(), 20);
		assert_ne!(secret, generate_secret());
		let now = 1_000_000_000;
		let step = step_at(now);
		let matched = |step, extra: &str| {
			let code = code_at(b"12345678901234567890", step);
			matching_step(b"12345678901234567890", &format!("{code}{extra}"), now)
		};
		for near in [step - 1, step, step + 1] {
			assert_eq!(matched(near, ""), Some(near));
			assert_eq!(matched(near, " \n"), Some(near));
			assert_eq!(matched(near, "0"), None);
		}
		assert_eq!(matched(step - 2, ""), None);
		assert_eq!(matched(step + 2, ""), None);
		assert_eq!(matching_step(&secret, "", now), None);
	}

	#[test]
	fn only_the_prefix_of_this_version_is_cut_off() {
		for len in [0, 10, 16, 20, 32, 51, 53, 64] {
			assert_eq!(without_prefix(vec![7; len]), vec![7; len]);
		}
		let stored = [[1; 32].as_slice(), &[2; 20]].concat();
		assert_eq!(without_prefix(stored), [2; 20]);
	}

	/// The examples of RFC 4648, without padding.
	#[test]
	fn base32_is_that_of_rfc_4648() {
		for (text, encoded) in [
			("", ""),
			("f", "MY"),
			("fo", "MZXQ"),
			("foo", "MZXW6"),
			("foob", "MZXW6YQ"),
			("fooba", "MZXW6YTB"),
			("foobar", "MZXW6YTBOI"),
		] {
			assert_eq!(base32(text.as_bytes()), encoded);
		}
	}

	#[test]
	fn a_name_cannot_change_the_link() {
		assert_eq!(
			link("My App", "a&secret=x:\u{e9}@example.com", b"foobar"),
			"otpauth://totp/My%20App:a%26secret%3Dx%3A%C3%A9%40example.com?secret=MZXW6YTBOI\
			 &issuer=My%20App&algorithm=SHA1&digits=6&period=30"
		);
	}
}
