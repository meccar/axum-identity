// Shared library-claim body for a server backend. Included via #[path]; `DB`, `connect`, `BACKEND`
use super::{DB, BACKEND, connect};
// are provided by the including file.

async fn mk_sign_in(pool: sqlx::Pool<DB>, opts: axum_identity::IdentityOptions)
	-> axum_identity::SignInManager<String, axum_identity::infra::stores::user_account_store::SqlUserAccountStore<DB, String>, axum_identity::Argon2PasswordHasher>
{
	use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
	use axum_identity::{SignInManager, UserAccountManager, Argon2PasswordHasher};
	SignInManager::new(UserAccountManager::new(SqlUserAccountStore::new(pool)), Argon2PasswordHasher::default(), opts)
}

pub async fn reset_first_password() {
	use axum_identity::core::abstractions::repository::Repository;
	use axum_identity::infra::stores::user_account_store::SqlUserAccountStore;
	use axum_identity::{TIdentityManager, TSignInManager, SignInResult, UserAccount};
	let pool = connect().await;
	let store = SqlUserAccountStore::<DB, String>::new(pool.clone());
	let sign_in = mk_sign_in(pool.clone(), axum_identity::IdentityOptions::default()).await;
	let mut user = UserAccount::<String>::create("carol");
	user.normalized_user_name = Some("CAROL".into());
	user.security_stamp = Some("stamp-1".into());
	user.concurrency_stamp = Some("conc-1".into());
	user.password_hash = None;
	Repository::create(&store, &user).await.unwrap();
	let before = sign_in.password_sign_in("carol", "first good password", false).await.unwrap();
	let token = sign_in.identity_manager().generate_password_reset_token(&user).await.unwrap();
	sign_in.identity_manager().reset_password(&mut user, token.expose(), "first good password").await.unwrap();
	let after = sign_in.password_sign_in("carol", "first good password", false).await.unwrap();
	eprintln!("[{BACKEND}] reset_first_password before={before:?} after={after:?}");
	assert_ne!(before, SignInResult::Success);
	assert_eq!(after, SignInResult::Success);
}

pub async fn recovery_codes_survive_new_password_and_revoke() {
	use axum_identity::{TIdentityManager, SecondFactor, SecretKeys, TwoFactorManager, UserAccount};
	let pool = connect().await;
	let sign_in = mk_sign_in(pool.clone(), axum_identity::IdentityOptions::default()).await;
	let keys = SecretKeys::new("x", &SecretKeys::generate_key()).unwrap();
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "x");
	let pw = "correct horse battery";
	let mut alice = UserAccount::<String>::create("alice");
	sign_in.identity_manager().create(&mut alice, pw).await.unwrap();
	// enrol via a session
	let session = sign_in.create_session_with(&alice, axum_identity::SessionStart::new([axum_identity::AuthMethod::Password])).await.unwrap();
	let enr = two_factor.begin_enrollment(session.expose(), pw, None).await.unwrap();
	// derive the current code from the base32 secret
	let secret = enr.secret.expose().to_owned();
	let code = {
		use axum_identity::infra::security::totp::{code_at, step_at};
		let digits = secret.bytes().map(|c| match c { b'A'..=b'Z' => c - b'A', _ => c - b'2' + 26 });
		let bits: Vec<u8> = digits.flat_map(|d| (0..5).rev().map(move |i| (d>>i)&1)).collect();
		let (bytes,_) = bits.as_chunks::<8>();
		let bytes: Vec<u8> = bytes.iter().map(|b| b.iter().fold(0,|a,bit| a<<1|bit)).collect();
		let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
		code_at(&bytes, step_at(i64::try_from(now).unwrap()))
	};
	let enabled = two_factor.confirm_enrollment(session.expose(), &code).await.unwrap();
	let recovery: Vec<String> = enabled.recovery_codes.iter().map(|c| c.expose().to_owned()).collect();
	// change the password (needs the fresh proof already on this session + the current password)
	let newtok = sign_in.change_password(enabled.session.expose(), pw, "another good password").await.unwrap();
	let _ = newtok;
	// a recovery code still works as the second factor of a new sign-in
	let found = sign_in.identity_manager().find_by_name("alice").await.unwrap().unwrap();
	let challenge = two_factor.start_challenge(&found).await.unwrap();
	let attempt = two_factor.complete_sign_in(challenge.expose(), SecondFactor::RecoveryCode(&recovery[0]), false).await.unwrap();
	let after_pw = attempt.session.is_some();
	// now revoke all sessions, then a recovery code STILL validates in a fresh challenge
	sign_in.revoke_sessions(&found.id).await.unwrap();
	let challenge2 = two_factor.start_challenge(&found).await.unwrap();
	let attempt2 = two_factor.complete_sign_in(challenge2.expose(), SecondFactor::RecoveryCode(&recovery[1]), false).await.unwrap();
	let after_revoke = attempt2.session.is_some();
	eprintln!("[{BACKEND}] recovery code valid after new password={after_pw} after revoke_sessions={after_revoke}");
	assert!(after_pw, "recovery code survives a new password");
	assert!(after_revoke, "recovery code survives revoke_sessions");
}

pub async fn sigma_one_letter() {
	use axum_identity::{TIdentityManager, IdentityError, UserAccount};
	let pool = connect().await;
	let mut opts = axum_identity::IdentityOptions::default();
	opts.user.allowed_user_name_characters = "βόλοςσΒΌΛΟΣ".into();
	let sign_in = mk_sign_in(pool.clone(), opts).await;
	let users = sign_in.identity_manager();
	let register = async |name: &str, email: &str| {
		let mut u = UserAccount::<String>::create(name);
		u.email = Some(email.into());
		users.create(&mut u, "a decent password here").await.map(|()| u.id)
	};
	let first = register("βόλος", "a@βόλος.example").await.unwrap();
	for name in ["βόλος", "βόλοσ", "ΒΌΛΟΣ"] {
		let found = users.find_by_name(name).await.unwrap().unwrap();
		assert_eq!(found.id, first, "[{BACKEND}] lookup {name}");
		let err = register(name, "b@x.example").await.unwrap_err();
		eprintln!("[{BACKEND}] register {name}: {err:?}");
		assert!(matches!(err, IdentityError::DuplicateUserName), "[{BACKEND}] {name}");
		// sign-in by the alternate spelling
		use axum_identity::{TSignInManager, SignInResult};
		let r = sign_in.password_sign_in(name, "a decent password here", false).await.unwrap();
		assert_eq!(r, SignInResult::Success, "[{BACKEND}] sign-in {name}");
	}
	eprintln!("[{BACKEND}] sigma one letter: OK");
}
