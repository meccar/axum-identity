//! Rules that need no database. Behaviour that does is covered by `tests/contract`, on every
//! backend.

use crate::infra::stores::user_account_store::SqlUserAccountStore;
use crate::{Argon2PasswordHasher, IdentityError, IdentityManager, TIdentityManager};
use crate::{IdentityOptions, UserAccountManager};

type Manager = IdentityManager<String, SqlUserAccountStore<sqlx::Sqlite, String>>;

/// The pool is lazy and never connects.
fn manager(options: IdentityOptions) -> Manager {
	let pool = sqlx::SqlitePool::connect_lazy("sqlite::memory:").unwrap();
	let users = UserAccountManager::new(SqlUserAccountStore::new(pool));
	IdentityManager::with_options(users, Argon2PasswordHasher::default(), options)
}

#[tokio::test]
async fn password_policy_reports_every_broken_rule() {
	// Length counts, not the kinds of characters.
	let users = manager(IdentityOptions::default());
	users.validate_password("just some words").unwrap();
	// The rules of version 0.1.
	let mut options = IdentityOptions::default();
	options.password.required_length = 8;
	options.password.required_unique_chars = 1;
	options.password.require_digit = true;
	options.password.require_lowercase = true;
	options.password.require_uppercase = true;
	options.password.require_non_alphanumeric = true;
	let old = manager(options);
	old.validate_password("Strong1!").unwrap();
	for (users, password, broken) in [
		(&users, "", 2),
		(&users, "just some word", 1),
		(&old, "", 6),
		(&old, "Aa1!bcd", 1),
		(&old, "Strong!!Pass", 1),
		(&old, "STRONG1!PASS", 1),
		(&old, "strong1!pass", 1),
		(&old, "Strong11Pass", 1),
	] {
		match users.validate_password(password) {
			Err(IdentityError::PasswordValidation(rules)) => {
				assert_eq!(rules.len(), broken, "{password}: {rules:?}");
			}
			other => panic!("{password}: {other:?}"),
		}
	}
}

#[tokio::test]
async fn password_rules_can_be_turned_off() {
	let mut options = IdentityOptions::default();
	options.password.required_length = 1;
	options.password.required_unique_chars = 1;
	manager(options).validate_password("a").unwrap();
}

#[tokio::test]
async fn names_and_emails_are_validated_and_normalized() {
	let users = manager(IdentityOptions::default());
	for name in ["alice", "a.b-c_d@e+1"] {
		users.validate_user_name(name).unwrap();
	}
	for name in ["", "bad name", "semi;colon", "émile"] {
		assert!(users.validate_user_name(name).is_err(), "{name}");
	}
	users.validate_email("a@b.co").unwrap();
	for email in ["", "a", "@b.co", "a@", "a@b@c"] {
		assert!(users.validate_email(email).is_err(), "{email}");
	}
	let long = format!("{}@b.co", "a".repeat(250));
	assert!(users.validate_email(&long).is_err());
	assert_eq!(users.normalize_user_name(" Alice "), "ALICE");
	assert_eq!(users.normalize_email(" Alice@B.co "), "ALICE@B.CO");
}
