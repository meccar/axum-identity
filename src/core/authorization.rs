//! Who is signed in, and what they may do. Independent of any web framework.

use std::fmt;
use std::sync::Arc;

use crate::core::entities::{UserAccount, UserClaim, normalize_role_name};
use crate::core::session::SessionInfo;

/// The signed-in user, with the roles and claims stored for them when the session was checked.
///
/// Holds no secrets. The fields cannot be changed, so a handler cannot raise its own privileges.
#[derive(Clone, PartialEq, Eq)]
pub struct Principal<TId> {
	id: TId,
	user_name: Option<String>,
	email: Option<String>,
	roles: Vec<String>,
	claims: Vec<(String, String)>,
	session: Option<SessionInfo>,
}

impl<TId: Clone> Principal<TId> {
	/// Claims without a type or value are left out.
	#[must_use]
	pub fn new(user: &UserAccount<TId>, roles: Vec<String>, claims: Vec<UserClaim<TId>>) -> Self {
		Self {
			id: user.id.clone(),
			user_name: user.user_name.clone(),
			email: user.email.clone(),
			roles,
			claims: claims
				.into_iter()
				.filter_map(|claim| claim.claim_type.zip(claim.claim_value))
				.collect(),
			session: None,
		}
	}

	/// Adds the session by which the user is signed in.
	#[must_use]
	pub fn with_session(mut self, session: SessionInfo) -> Self {
		self.session = Some(session);
		self
	}
}

impl<TId> Principal<TId> {
	#[must_use]
	pub fn id(&self) -> &TId {
		&self.id
	}

	#[must_use]
	pub fn user_name(&self) -> Option<&str> {
		self.user_name.as_deref()
	}

	#[must_use]
	pub fn email(&self) -> Option<&str> {
		self.email.as_deref()
	}

	/// The names of the user's roles.
	#[must_use]
	pub fn roles(&self) -> &[String] {
		&self.roles
	}

	/// The user's claims, as pairs of type and value.
	#[must_use]
	pub fn claims(&self) -> &[(String, String)] {
		&self.claims
	}

	/// The session of this request, if the authenticator told.
	#[must_use]
	pub fn session(&self) -> Option<&SessionInfo> {
		self.session.as_ref()
	}

	/// Whether the user has the role with this name. Names are compared like everywhere else, by
	/// [`normalize_role_name`]: `admin` and `Admin` are one role.
	#[must_use]
	pub fn has_role(&self, role: &str) -> bool {
		let role = normalize_role_name(role);
		self.roles.iter().any(|r| normalize_role_name(r) == role)
	}

	/// Whether the user has a claim with exactly this type and value.
	#[must_use]
	pub fn has_claim(&self, claim_type: &str, value: &str) -> bool {
		self.claims
			.iter()
			.any(|(t, v)| t == claim_type && v == value)
	}
}

/// Leaves out the email address and claims, which are personal data.
impl<TId: fmt::Debug> fmt::Debug for Principal<TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Principal")
			.field("id", &self.id)
			.field("roles", &self.roles)
			.finish_non_exhaustive()
	}
}

type Rule<TId> = dyn Fn(&Principal<TId>) -> bool + Send + Sync;

/// A rule that decides whether a signed-in user may do something.
///
/// It sees only the user. Whether someone may touch a certain record depends on the record too, so
/// check that in the handler.
pub struct Policy<TId> {
	allows: Arc<Rule<TId>>,
}

impl<TId: 'static> Policy<TId> {
	/// Allows the users for whom `allows` returns `true`.
	pub fn new(allows: impl Fn(&Principal<TId>) -> bool + Send + Sync + 'static) -> Self {
		Self {
			allows: Arc::new(allows),
		}
	}

	/// Allows users with this role. See [`Principal::has_role`].
	pub fn role(role: impl Into<String>) -> Self {
		let role = role.into();
		Self::new(move |user| user.has_role(&role))
	}

	/// Allows users with this claim. See [`Principal::has_claim`].
	pub fn claim(claim_type: impl Into<String>, value: impl Into<String>) -> Self {
		let (claim_type, value) = (claim_type.into(), value.into());
		Self::new(move |user| user.has_claim(&claim_type, &value))
	}

	/// Allows users whom both policies allow.
	#[must_use]
	pub fn and(self, other: Self) -> Self {
		Self::new(move |user| self.allows(user) && other.allows(user))
	}

	/// Allows users whom at least one of the policies allows.
	#[must_use]
	pub fn or(self, other: Self) -> Self {
		Self::new(move |user| self.allows(user) || other.allows(user))
	}

	#[must_use]
	pub fn allows(&self, user: &Principal<TId>) -> bool {
		(self.allows)(user)
	}
}

impl<TId> Clone for Policy<TId> {
	fn clone(&self) -> Self {
		Self {
			allows: self.allows.clone(),
		}
	}
}

impl<TId> fmt::Debug for Policy<TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Policy").finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn user(roles: &[&str], claims: &[(Option<&str>, Option<&str>)]) -> Principal<String> {
		let account = UserAccount::<String>::create("alice");
		let claims = claims
			.iter()
			.map(|(claim_type, value)| {
				let mut claim = UserClaim::create(account.id.clone());
				claim.claim_type = claim_type.map(Into::into);
				claim.claim_value = value.map(Into::into);
				claim
			})
			.collect();
		Principal::new(&account, roles.iter().map(|&r| r.into()).collect(), claims)
	}

	#[test]
	fn roles_match_by_normalized_name_and_claims_exactly() {
		let user = user(
			&["Admin", "R\u{e9}dacteur"],
			&[(Some("dept"), Some("it")), (Some("x"), None)],
		);
		for role in ["admin", "Admin", "ADMIN", " admin ", "re\u{301}dacteur"] {
			assert!(Policy::role(role).allows(&user), "{role}");
		}
		for role in ["adm", "admins", "ad min", "redacteur", ""] {
			assert!(!Policy::role(role).allows(&user), "{role}");
		}
		assert!(Policy::claim("dept", "it").allows(&user));
		for (claim_type, value) in [("dept", "IT"), ("Dept", "it"), ("it", "dept"), ("x", "")] {
			assert!(!Policy::claim(claim_type, value).allows(&user));
		}
	}

	#[test]
	fn policies_combine() {
		let (yes, no) = (|| Policy::new(|_| true), || Policy::new(|_| false));
		let user = user(&[], &[]);
		assert!(yes().and(yes()).allows(&user));
		assert!(!yes().and(no()).allows(&user));
		assert!(!no().and(yes()).allows(&user));
		assert!(yes().or(no()).allows(&user));
		assert!(no().or(yes()).allows(&user));
		assert!(!no().or(no()).allows(&user));
	}
}
