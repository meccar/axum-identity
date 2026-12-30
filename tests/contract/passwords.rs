//! The password policy (SEC-8), hashes that need replacing (SEC-10), and what registration tells
//! (SEC-3).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum_identity::{
	Argon2Options, Argon2PasswordHasher, IdentityError, IdentityOptions, PasswordHasher,
	PasswordOptions, PasswordOwner, PasswordValidator, PasswordVerificationResult, SignInManager,
	SignInResult, TIdentityManager, TSignInManager, UserAccount, UserAccountManager,
};

use crate::common::{
	FastHasher, OTHER_PASSWORD, PASSWORD, TestDb, Users, db, fast_hasher, migrated, sign_in,
};

struct NoCompanyName;

impl PasswordValidator for NoCompanyName {
	fn validate(&self, password: &str, _: &PasswordOptions) -> Vec<String> {
		if password.to_lowercase().contains("acme") {
			vec!["password must not contain the company name".into()]
		} else {
			Vec::new()
		}
	}
}

/// Refuses a password with the first part of the user's address in it.
struct NoPartOfTheAddress;

impl PasswordValidator for NoPartOfTheAddress {
	fn validate(&self, _: &str, _: &PasswordOptions) -> Vec<String> {
		Vec::new()
	}

	fn validate_for(
		&self,
		password: &str,
		_: &PasswordOptions,
		owner: PasswordOwner<'_>,
	) -> Vec<String> {
		let name = owner.email.and_then(|email| email.split('@').next());
		if name.is_some_and(|name| password.contains(name)) {
			vec!["password must not contain the address".into()]
		} else {
			Vec::new()
		}
	}
}

/// RT-108. A check of the host sees the user too.
#[tokio::test]
async fn nobody_gets_their_own_name_or_address_as_a_password() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool).with_password_validator(NoPartOfTheAddress);
	let users = sign_in.identity_manager();
	let named = || {
		let mut user = UserAccount::<String>::create("alice-in-wonderland");
		user.email = Some("liddell.a@example.com".into());
		user
	};
	let mut alice = named();
	users.create(&mut alice, PASSWORD).await.unwrap();
	let mut without = UserAccount::<String>::create("without-a-password");
	without.email = Some("liddell.b@example.com".into());
	users.create(&mut without, PASSWORD).await.unwrap();
	users.remove_password(&mut without).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let session = session.expose();
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	for (bad, others, reason) in [
		(
			"Alice-in-Wonderland",
			"WITHOUT-a-password",
			"user name or email address",
		),
		(
			"LIDDELL.A@example.com",
			"LIDDELL.B@example.com",
			"user name or email address",
		),
		(
			"it is liddell.a, really",
			"it is liddell.b, really",
			"must not contain the address",
		),
	] {
		let (mut copy, mut other) = (alice.clone(), without.clone());
		let results = [
			users.create(&mut named(), bad).await,
			users.set_password(&mut copy, bad).await,
			users.change_password(&mut copy, PASSWORD, bad).await,
			users.reset_password(&mut copy, reset.expose(), bad).await,
			users.add_password(&mut other, others).await,
			sign_in
				.change_password(session, PASSWORD, bad)
				.await
				.map(drop),
		];
		for (way, result) in results.into_iter().enumerate() {
			match result {
				Err(IdentityError::PasswordValidation(why)) => {
					assert_eq!(why.len(), 1, "{bad}, {way}: {why:?}");
					assert!(why[0].contains(reason), "{bad}, {way}: {why:?}");
				}
				other => panic!("{bad}, {way}: {other:?}"),
			}
		}
		// Without a valid token, the answer must not tell that this is the name of the user.
		let guess = users.reset_password(&mut copy, "wrong", bad).await;
		assert!(matches!(guess, Err(IdentityError::InvalidToken)), "{bad}");
		assert_eq!(copy, alice);
		// Nobody said whose password it is, and someone else may have it.
		users.validate_password(bad).unwrap();
		users.set_password(&mut other, bad).await.unwrap();
		without = other;
		users.remove_password(&mut without).await.unwrap();
	}
	let stored = users.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(stored, alice);
	// The refusals used up neither the session nor the token.
	assert!(sign_in.find_session_user(session).await.unwrap().is_some());
	users
		.reset_password(&mut alice, reset.expose(), OTHER_PASSWORD)
		.await
		.unwrap();
}

/// Every way to a new password has to apply the same rules, also those of the host and the hasher.
#[tokio::test]
async fn every_new_password_has_to_meet_the_same_rules() {
	#[derive(Clone)]
	struct NoZero(FastHasher);
	impl PasswordHasher for NoZero {
		fn check_input(&self, password: &str) -> Result<(), String> {
			if password.contains('\0') {
				Err("no zero bytes".into())
			} else {
				Ok(())
			}
		}
		fn hash_password(&self, password: &str) -> Result<String, String> {
			self.0.hash_password(password)
		}
		fn verify_password(
			&self,
			password: &str,
			hash: &str,
		) -> Result<PasswordVerificationResult, String> {
			self.0.verify_password(password, hash)
		}
	}

	let db = db!(migrated());
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let options = IdentityOptions::default();
	let sign_in = SignInManager::new(users, NoZero(fast_hasher()), options)
		.with_password_validator(NoCompanyName);
	// Clones have the same rules.
	let sign_in = sign_in.clone();
	let users = sign_in.identity_manager();
	let mut alice = UserAccount::<String>::create("alice");
	users.create(&mut alice, PASSWORD).await.unwrap();
	let mut without = UserAccount::<String>::create("without");
	users.create(&mut without, PASSWORD).await.unwrap();
	users.remove_password(&mut without).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let before = users.find_by_id(&alice.id).await.unwrap().unwrap();
	let long = "a long password ".repeat(9);
	for (bad, reason) in [
		("fourteen chars", "at least 15"),
		(long.as_str(), "at most 128"),
		("aaaabbbbccccdddd", "unique"),
		("i work at ACME, you know", "company"),
		("zero \0 in the middle", "zero"),
	] {
		let reset = users.generate_password_reset_token(&before).await.unwrap();
		let mut new = UserAccount::<String>::create("new");
		let results = [
			users.validate_password(bad),
			users.hash_password_async(bad).await.map(drop),
			users.create(&mut new, bad).await,
			users.change_password(&mut alice, PASSWORD, bad).await,
			users.set_password(&mut alice, bad).await,
			users.add_password(&mut without, bad).await,
			users.reset_password(&mut alice, reset.expose(), bad).await,
			sign_in
				.change_password(session.expose(), PASSWORD, bad)
				.await
				.map(drop),
		];
		for (index, result) in results.into_iter().enumerate() {
			let Err(IdentityError::PasswordValidation(reasons)) = result else {
				panic!("{index} {bad}: {result:?}");
			};
			assert_eq!(reasons.len(), 1, "{index}: {reasons:?}");
			assert!(reasons[0].contains(reason), "{index}: {reasons:?}");
		}
		assert_eq!(users.find_by_name("new").await.unwrap(), None);
		assert_eq!(users.find_by_id(&alice.id).await.unwrap().unwrap(), before);
	}
}

/// The rules are for new passwords. Otherwise a stricter policy would lock existing users out.
#[tokio::test]
async fn an_existing_password_keeps_working_under_new_rules() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.password.required_length = 1;
	options.password.required_unique_chars = 1;
	options.password.max_length = 1000;
	let before = crate::common::sign_in_with(&db.pool, options);
	let long = "x".repeat(1000);
	for (name, password) in [("short", "x"), ("long", &long)] {
		let mut user = UserAccount::<String>::create(name);
		let users = before.identity_manager();
		users.create(&mut user, password).await.unwrap();
		let now = sign_in(&db.pool).with_password_validator(NoCompanyName);
		let result = now.password_sign_in(name, password, true).await.unwrap();
		assert_eq!(result, SignInResult::Success);
	}
}

#[derive(Clone)]
struct CountingHasher<H>(H, Arc<AtomicUsize>);

impl<H: PasswordHasher> PasswordHasher for CountingHasher<H> {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		self.0.hash_password(password)
	}

	fn verify_password(
		&self,
		password: &str,
		hash: &str,
	) -> Result<PasswordVerificationResult, String> {
		self.0.verify_password(password, hash)
	}
}

/// Signs alice in three times with `new`, after she registered with `old`. Returns how often a new
/// hash was made, and whether the stored one changed.
async fn rehashes<A, B>(db: &TestDb, name: &str, old: A, new: B) -> (usize, bool)
where
	A: PasswordHasher + Clone + 'static,
	B: PasswordHasher + Clone + 'static,
{
	let users = || UserAccountManager::new(Users::new(db.pool.clone()));
	let before = SignInManager::new(users(), old, IdentityOptions::default());
	let before = before.identity_manager();
	let mut alice = UserAccount::<String>::create(name);
	before.create(&mut alice, PASSWORD).await.unwrap();
	let calls = Arc::new(AtomicUsize::new(0));
	let hasher = CountingHasher(new, calls.clone());
	let after = SignInManager::new(users(), hasher, IdentityOptions::default());
	for _ in 0..3 {
		let result = after.password_sign_in(name, PASSWORD, true).await;
		assert_eq!(result.unwrap(), SignInResult::Success);
	}
	let made = calls.load(Ordering::SeqCst);
	let wrong = after.password_sign_in(name, "wrong", false).await;
	assert_eq!(wrong.unwrap(), SignInResult::InvalidCredentials);
	assert_eq!(calls.load(Ordering::SeqCst), made);
	let stored = before.find_by_id(&alice.id).await.unwrap().unwrap();
	(made, stored.password_hash != alice.password_hash)
}

fn argon2(change: impl Fn(&mut Argon2Options)) -> Argon2PasswordHasher {
	let mut options = Argon2Options::default();
	(options.memory_kib, options.iterations) = (7168, 5);
	change(&mut options);
	Argon2PasswordHasher::new(options).unwrap()
}

/// With the real hasher: a weaker hash is replaced once, and an equal or stronger one never.
#[tokio::test]
async fn a_hash_is_replaced_only_if_it_is_weaker() {
	let db = db!(migrated());
	let normal = || argon2(|_| {});
	let stronger = || argon2(|options| options.iterations = 6);
	assert_eq!(rehashes(&db, "equal", normal(), normal()).await, (0, false));
	assert_eq!(
		rehashes(&db, "weaker", normal(), stronger()).await,
		(1, true)
	);
	assert_eq!(
		rehashes(&db, "stronger", stronger(), normal()).await,
		(0, false)
	);
}

#[cfg(feature = "bcrypt")]
#[tokio::test]
async fn bcrypt_as_the_main_hasher_does_not_rehash_every_time() {
	use axum_identity::BcryptPasswordHasher;
	let db = db!(migrated());
	let cost = |cost| BcryptPasswordHasher::new(cost).unwrap();
	assert_eq!(rehashes(&db, "equal", cost(10), cost(10)).await, (0, false));
	assert_eq!(rehashes(&db, "weaker", cost(10), cost(11)).await, (1, true));
	assert_eq!(
		rehashes(&db, "stronger", cost(11), cost(10)).await,
		(0, false)
	);
	// For Argon2, bcrypt is an outdated algorithm at any cost.
	let argon2 = argon2(|_| {});
	assert_eq!(rehashes(&db, "bcrypt", cost(10), argon2).await, (1, true));
}

/// Whoever has no acceptable input learns nothing, and a taken name costs as much as a free one.
#[tokio::test]
async fn registration_does_the_same_work_whether_or_not_a_name_is_taken() {
	let db = db!(migrated());
	let calls = Arc::new(AtomicUsize::new(0));
	let hasher = CountingHasher(fast_hasher(), calls.clone());
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let sign_in = SignInManager::new(users, hasher, IdentityOptions::default());
	let users = sign_in.identity_manager();
	let create = async |name: &str, email: &str, password: &str| {
		calls.store(0, Ordering::SeqCst);
		let mut user = UserAccount::<String>::create(name);
		user.email = Some(email.into());
		let result = users.create(&mut user, password).await;
		(calls.load(Ordering::SeqCst), result)
	};
	create("alice", "alice@example.com", PASSWORD)
		.await
		.1
		.unwrap();
	for (name, email) in [
		("alice", "new@example.com"),
		("new", "alice@example.com"),
		("new", "new@example.com"),
	] {
		let (made, result) = create(name, email, "too short").await;
		assert_eq!(made, 0);
		assert!(
			matches!(result, Err(IdentityError::PasswordValidation(_))),
			"{result:?}"
		);
	}
	let (made, result) = create("alice", "not an address", OTHER_PASSWORD).await;
	assert_eq!(made, 0);
	assert!(
		matches!(result, Err(IdentityError::InvalidEmail)),
		"{result:?}"
	);
	for (name, email, taken) in [
		("alice", "new@example.com", true),
		("new", "alice@example.com", true),
		("new", "new@example.com", false),
	] {
		let (made, result) = create(name, email, OTHER_PASSWORD).await;
		assert_eq!(made, 1, "{name} {email}");
		assert_eq!(result.is_err(), taken, "{result:?}");
	}
}

/// A hasher may refuse a password that is too long for it. If only unknown users ran into that,
/// one long password would tell who has an account.
#[cfg(feature = "bcrypt")]
#[tokio::test]
async fn a_password_the_hasher_cannot_take_tells_nothing() {
	use axum_identity::{BcryptPasswordHasher, SignInFailure};
	let db = db!(migrated());
	let users = UserAccountManager::new(Users::new(db.pool.clone()));
	let hasher = BcryptPasswordHasher::new(10).unwrap();
	let sign_in = SignInManager::new(users, hasher, IdentityOptions::default());
	let users = sign_in.identity_manager();
	for name in ["alice", "external", "damaged"] {
		let mut user = UserAccount::<String>::create(name);
		users.create(&mut user, PASSWORD).await.unwrap();
		if name == "external" {
			users.remove_password(&mut user).await.unwrap();
		}
	}
	sqlx::raw_sql("UPDATE user_accounts SET password_hash = '$2b$' WHERE user_name = 'damaged'")
		.execute(&db.pool)
		.await
		.unwrap();
	let long = "long password ".repeat(6);
	for password in ["wrong", "zero\0byte", &long] {
		for (name, failure) in [
			("nobody", SignInFailure::UnknownUser),
			("alice", SignInFailure::WrongPassword),
			("external", SignInFailure::WrongPassword),
			("damaged", SignInFailure::DamagedHash),
		] {
			let attempt = sign_in.authenticate(name, password, true).await.unwrap();
			assert_eq!(attempt.result, SignInResult::InvalidCredentials, "{name}");
			assert_eq!(attempt.failure, Some(failure), "{name}");
		}
	}
}
