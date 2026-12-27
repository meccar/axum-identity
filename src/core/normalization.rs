//! The one rule by which names and email addresses are compared.

use unicode_normalization::UnicodeNormalization;

/// The characters outside ASCII for which Unicode prescribes an ASCII character as the normal form:
/// the Greek question mark, a Greek accent and the Kelvin sign. A test checks that there are no
/// others.
const ASCII_IN_DISGUISE: [char; 3] = ['\u{37e}', '\u{1fef}', '\u{212a}'];

/// No name of a user or role, and no address, is longer, in bytes: they have at most 256 characters,
/// with spaces around them at most a few more. Normalizing megabytes from a request would cost a
/// stranger nothing and the server a tenth of a second.
pub(crate) const LONGEST_LOOKUP: usize = 4096;

/// Removes surrounding ASCII whitespace, changes to upper case, and gives characters that can be
/// written in several ways one form.
///
/// A character outside ASCII never becomes an ASCII one. Otherwise a name or address could be made
/// up that passes for someone else's.
pub(crate) fn normalize(text: &str) -> String {
	let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
	if text.is_ascii() {
		// The same, only faster.
		return text.to_ascii_uppercase();
	}
	normalize_unicode(text)
}

fn normalize_unicode(text: &str) -> String {
	let mut normalized = String::with_capacity(text.len());
	for part in text.split_inclusive(ASCII_IN_DISGUISE) {
		let end = part.trim_end_matches(ASCII_IN_DISGUISE).len();
		let (part, disguised) = part.split_at(end);
		let mut upper = String::with_capacity(part.len());
		for c in part.nfc() {
			// `\u{131}` becomes `I`, and `\u{df}` becomes `SS`.
			if !c.is_ascii() && c.to_uppercase().any(|u| u.is_ascii()) {
				upper.push(c);
			} else {
				upper.extend(c.to_uppercase());
			}
		}
		// Upper case can separate characters again.
		normalized.extend(upper.nfc());
		normalized.push_str(disguised);
	}
	normalized
}

#[cfg(test)]
mod tests {
	use super::{normalize, normalize_unicode};

	#[test]
	fn no_other_character_becomes_ascii() {
		// Between these ranges, Unicode has assigned nothing.
		for c in ('\u{80}'..'\u{34000}').chain('\u{e0000}'..'\u{e0200}') {
			let once = normalize(&c.to_string());
			assert!(
				!once.is_empty() && !once.contains(|c: char| c.is_ascii()),
				"{c:?}: {once:?}"
			);
			assert_eq!(normalize(&once), once, "{c:?}");
		}
	}

	#[test]
	fn the_short_way_for_ascii_gives_the_same() {
		for c in '\0'..='\u{7f}' {
			let inside = format!("a{c}b{c}{c}Z");
			assert_eq!(normalize(&inside), normalize_unicode(&inside), "{c:?}");
			if !c.is_ascii_whitespace() {
				let alone = c.to_string();
				assert_eq!(normalize(&alone), normalize_unicode(&alone), "{c:?}");
			}
		}
		assert_eq!(normalize_unicode(""), "");
	}

	#[test]
	fn lookalikes_in_an_address_stay_different() {
		let mike = normalize("mike@x.com");
		assert_eq!(mike, "MIKE@X.COM");
		assert_eq!(normalize(" Mike@X.com\n"), mike);
		for other in [
			"m\u{131}ke@x.com",
			"mi\u{212a}e@x.com",
			"mi\u{212a}\u{212a}e@x.com",
			"mike@\u{445}.com",
			"mike@x.com\u{37e}",
		] {
			assert_ne!(normalize(other), mike, "{other}");
			assert_eq!(normalize(&normalize(other)), normalize(other), "{other}");
		}
		assert_eq!(normalize("jos\u{e9}@x.com"), normalize("JOSE\u{301}@x.com"));
	}
}
