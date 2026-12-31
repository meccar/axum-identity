//! Which names and email addresses are the same (SEC-12), and how stored ones are brought up to
//! date.

use axum_identity::core::abstractions::internal::PageRequest;
use axum_identity::core::abstractions::repository::Repository;
use axum_identity::{IdentityError, SignInResult, TIdentityManager, TSignInManager, UserAccount};

use crate::common::{PASSWORD, Users, db, migrated, sign_in};

/// Addresses that used to be, or could be taken for, `mike@x.com`.
const LOOKALIKES: [&str; 2] = ["m\u{131}ke@x.com", "mi\u{212a}e@x.com"];

#[tokio::test]
async fn a_lookalike_address_belongs_to_someone_else() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let register = async |name: &str, email: &str| {
		let mut user = UserAccount::<String>::create(name);
		user.email = Some(email.into());
		users.create(&mut user, PASSWORD).await.map(|()| user.id)
	};
	let mike = register("mike", "mike@x.com").await.unwrap();
	for other in LOOKALIKES {
		assert_eq!(users.find_by_email(other).await.unwrap(), None, "{other}");
	}
	let mut ids = vec![mike.clone()];
	for (name, email) in ["other", "another"].into_iter().zip(LOOKALIKES) {
		ids.push(register(name, email).await.unwrap());
	}
	for (email, id) in ["mike@x.com"].into_iter().chain(LOOKALIKES).zip(&ids) {
		let found = users.find_by_email(email).await.unwrap().unwrap();
		assert_eq!(&found.id, id, "{email}");
	}
	// Ordinary addresses are unaffected.
	for same in ["MIKE@x.com", "Mike@X.Com", " mike@x.com "] {
		let found = users.find_by_email(same).await.unwrap().unwrap();
		assert_eq!(found.id, mike, "{same}");
	}
	let error = register("third", "MIKE@X.COM").await.unwrap_err();
	assert!(matches!(error, IdentityError::DuplicateEmail), "{error}");
}

/// Stores a user as the version before did, with another rule.
async fn old_user(users: &Users, name: &str, email: &str, normalized: [&str; 2]) -> String {
	let mut user = crate::common::full_user("x");
	user.user_name = Some(name.into());
	user.email = Some(email.into());
	user.normalized_user_name = Some(normalized[0].into());
	user.normalized_email = Some(normalized[1].into());
	users.create(&user).await.unwrap();
	user.id
}

#[tokio::test]
async fn existing_users_are_brought_up_to_date_once() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let store = Users::new(db.pool.clone());
	let mike = old_user(
		&store,
		"m\u{131}ke",
		"m\u{131}ke@x.com",
		["MIKE", "MIKE@X.COM"],
	)
	.await;
	let anna = old_user(&store, "anna", "anna@x.com", ["ANNA", "ANNA@X.COM"]).await;
	let before = users.find_by_id(&mike).await.unwrap().unwrap();
	// Not even before the upgrade step may the wrong user be found.
	assert_eq!(users.find_by_email("mike@x.com").await.unwrap(), None);
	assert_eq!(users.find_by_name("mike").await.unwrap(), None);

	let result = users.renormalize_users().await.unwrap();
	assert_eq!((result.updated, result.collisions), (1, vec![]));
	assert_eq!(users.find_by_email("mike@x.com").await.unwrap(), None);
	let after = users
		.find_by_email("m\u{131}ke@x.com")
		.await
		.unwrap()
		.unwrap();
	assert_eq!(after.id, mike);
	assert_eq!(
		users.find_by_name("M\u{131}KE").await.unwrap().unwrap().id,
		mike
	);
	// Nobody is signed out, and nothing else changes.
	let mut expected = before;
	expected.normalized_user_name = after.normalized_user_name.clone();
	expected.normalized_email = after.normalized_email.clone();
	expected.concurrency_stamp = after.concurrency_stamp.clone();
	assert_eq!(after, expected);
	let found = users.find_by_email("anna@x.com").await.unwrap().unwrap();
	assert_eq!(found.id, anna);
	assert_eq!(found.concurrency_stamp.as_deref(), Some("concurrency"));
	assert_eq!(users.renormalize_users().await.unwrap().updated, 0);
}

/// Users are read a page at a time. The last one must not be forgotten.
#[tokio::test]
async fn users_on_later_pages_are_brought_up_to_date_too() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let store = Users::new(db.pool.clone());
	let mut many: Vec<_> = (0..=PageRequest::MAX_PER_PAGE)
		.map(|n| crate::common::full_user(&format!("user{n}")))
		.collect();
	let last = many.last_mut().unwrap();
	last.id = "zzz".into();
	last.normalized_user_name = Some("OLD".into());
	store.bulk_create(&many).await.unwrap();
	let result = sign_in.identity_manager().renormalize_users().await;
	assert_eq!(result.unwrap().updated, 1);
	let found = store.find_by_id(&"zzz".to_owned()).await.unwrap().unwrap();
	assert_ne!(found.normalized_user_name.as_deref(), Some("OLD"));
}

#[tokio::test]
async fn users_who_now_collide_are_reported_and_not_merged() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let store = Users::new(db.pool.clone());
	// One address, written in two ways that the old rule told apart.
	let composed = ("jos\u{e9}@x.com", "JOS\u{c9}@X.COM");
	let separate = ("jose\u{301}@x.com", "JOSE\u{301}@X.COM");
	let kept = old_user(&store, "a", composed.0, ["A", composed.1]).await;
	let reported = old_user(&store, "b", separate.0, ["B", separate.1]).await;
	// Each of these waits for the value that the next one gives up.
	for (name, stored) in [("q1", "Q2"), ("q2", "Q3"), ("q3", "OLD")] {
		let email = format!("{name}@x.com");
		old_user(&store, name, &email, [stored, &email.to_uppercase()]).await;
	}
	for _ in 0..2 {
		let result = users.renormalize_users().await.unwrap();
		assert_eq!(result.collisions, std::slice::from_ref(&reported));
	}
	for name in ["q1", "q2", "q3"] {
		assert!(users.find_by_name(name).await.unwrap().is_some(), "{name}");
	}
	let found = users.find_by_email(separate.0).await.unwrap().unwrap();
	assert_eq!(found.id, kept);
	// The documented repair.
	let mut other = users.find_by_id(&reported).await.unwrap().unwrap();
	users
		.set_email(&mut other, Some("other@x.com"))
		.await
		.unwrap();
	assert_eq!(users.renormalize_users().await.unwrap().collisions, [""; 0]);
}

/// Some letters have no upper case of their own. Such a user must still be able to sign in.
#[tokio::test]
async fn a_name_with_other_letters_still_works() {
	let db = db!(migrated());
	let mut options = axum_identity::IdentityOptions::default();
	options.user.allowed_user_name_characters = "stra\u{df}e".into();
	let sign_in = crate::common::sign_in_with(&db.pool, options);
	let users = sign_in.identity_manager();
	for name in ["stra\u{df}e", "strasse"] {
		let mut user = UserAccount::<String>::create(name);
		users.create(&mut user, PASSWORD).await.unwrap();
		let result = sign_in.password_sign_in(name, PASSWORD, true).await;
		assert_eq!(result.unwrap(), SignInResult::Success, "{name}");
	}
}

/// The Greek `s` has another form at the end of a word, and both have the same upper case. So they
/// are the same letter here, and nobody can register the other spelling of a name or address.
#[tokio::test]
async fn both_forms_of_sigma_are_the_same_letter() {
	let db = db!(migrated());
	let mut options = axum_identity::IdentityOptions::default();
	options.user.allowed_user_name_characters = "βόλοςσΒΌΛΟΣ".into();
	let sign_in = crate::common::sign_in_with(&db.pool, options);
	let users = sign_in.identity_manager();
	let register = async |name: &str, email: &str| {
		let mut user = UserAccount::<String>::create(name);
		user.email = Some(email.into());
		users.create(&mut user, PASSWORD).await.map(|()| user.id)
	};
	let first = register("βόλος", "a@βόλος.example").await.unwrap();
	for name in ["βόλος", "βόλοσ", "ΒΌΛΟΣ"] {
		let email = format!("a@{name}.example");
		let found = users.find_by_name(name).await.unwrap().unwrap();
		// The stored spelling stays, and mail goes only there.
		assert_eq!(found.email.as_deref(), Some("a@βόλος.example"));
		assert_eq!(found.id, first, "{name}");
		let found = users.find_by_email(&email).await.unwrap().unwrap();
		assert_eq!(found.id, first, "{email}");
		let result = sign_in.password_sign_in(name, PASSWORD, true).await;
		assert_eq!(result.unwrap(), SignInResult::Success, "{name}");
		let error = register(name, "b@x.com").await.unwrap_err();
		assert!(matches!(error, IdentityError::DuplicateUserName), "{error}");
		let error = register("λόλο", &email).await.unwrap_err();
		assert!(matches!(error, IdentityError::DuplicateEmail), "{error}");
	}
}
