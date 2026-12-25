use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use ulid::Ulid;
use unicode_normalization::UnicodeNormalization;

use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Entity;

/// The form in which role names are compared and stored in `normalized_name`: without surrounding
/// ASCII whitespace, in upper case, and with one representation for characters that have several.
///
/// ```
/// use axum_identity::normalize_role_name;
/// assert_eq!(normalize_role_name(" Admin "), "ADMIN");
/// assert_eq!(normalize_role_name("Re\u{301}dacteur"), normalize_role_name("R\u{e9}dacteur"));
/// // A letter that only looks like another one, here an i without its dot, stays different.
/// assert_ne!(normalize_role_name("adm\u{131}n"), "ADMIN");
/// ```
#[must_use]
pub fn normalize_role_name(name: &str) -> String {
	let mut upper = String::with_capacity(name.len());
	for c in name.trim_matches(|c: char| c.is_ascii_whitespace()).nfc() {
		// Some letters outside ASCII have ASCII in upper case: `\u{131}` becomes `I`, and `\u{df}`
		// becomes `SS`. Such a name could then pass for another role.
		if !c.is_ascii() && c.to_uppercase().any(|u| u.is_ascii()) {
			upper.push(c);
		} else {
			upper.extend(c.to_uppercase());
		}
	}
	// Upper case can separate characters again.
	upper.nfc().collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow)]
pub struct Role<TId> {
	pub id: TId,
	pub name: Option<String>,
	/// [`normalize_role_name`] of `name`, and unique. `RoleManager` sets it when it saves a role.
	pub normalized_name: Option<String>,
	pub concurrency_stamp: Option<String>,
}

impl<TId: IdentityId> Role<TId> {
	pub fn new(id: TId, name: impl Into<String>) -> Self {
		let name = name.into();
		Self {
			id,
			normalized_name: Some(normalize_role_name(&name)),
			name: Some(name),
			concurrency_stamp: Some(Ulid::generate().to_string()),
		}
	}

	pub fn create(name: impl Into<String>) -> Self {
		Self::new(TId::generate(), name)
	}
}

impl<TId: Clone> Entity for Role<TId> {
	type Id = TId;
	fn id(&self) -> TId {
		self.id.clone()
	}
}

#[cfg(test)]
mod tests {
	use super::normalize_role_name;

	#[test]
	fn only_the_same_name_in_another_form_is_equal() {
		for name in ["admin", "ADMIN", "\t Admin \r\n"] {
			assert_eq!(normalize_role_name(name), "ADMIN");
		}
		assert_eq!(
			normalize_role_name("\u{e9}"),
			normalize_role_name("E\u{301}")
		);
		// Upper case has no single character for this one.
		assert_eq!(
			normalize_role_name("\u{1f0}"),
			normalize_role_name("j\u{30c}")
		);
		assert_eq!(normalize_role_name("\u{434}"), "\u{414}");
		// Letters whose upper case consists of several characters.
		assert_eq!(
			normalize_role_name("\u{390}"),
			normalize_role_name("\u{3b9}\u{308}\u{301}")
		);
		for (lookalike, name) in [
			("adm\u{131}n", "admin"),
			("admin\u{a0}", "admin"),
			("\u{3000}admin", "admin"),
			("admin\u{200b}", "admin"),
			("\u{430}dmin", "admin"),
			("\u{ff41}dmin", "admin"),
			("\u{17f}upport", "support"),
			("stra\u{df}e", "strasse"),
			("o\u{fb03}ce", "office"),
			("\u{1f0}", "j"),
		] {
			assert_ne!(
				normalize_role_name(lookalike),
				normalize_role_name(name),
				"{lookalike}"
			);
		}
		for name in ["adm\u{131}n", "stra\u{df}e", "\u{390}", "\u{1f0}"] {
			let once = normalize_role_name(name);
			assert_eq!(normalize_role_name(&once), once, "{name}");
		}
	}
}
