//! Shared by the attacks.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum_identity::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use axum_identity::infra::security::totp::{code_at, step_at};
use axum_identity::{
	AuthMethod, IdentityOptions, SecondFactor, SecretKeys, SecretToken, SessionStart,
	SignInManager, TIdentityManager, TwoFactorManager, UserAccount, UserAccountManager,
};
use sqlx::pool::PoolOptions;
use sqlx::{Database, Pool};

use crate::backend::Db;
use crate::common::{FastHasher, PASSWORD, TestDb, Users, fast_hasher};

pub(crate) type SignIn = SignInManager<String, Users, Counting>;
pub(crate) type TwoFactor = TwoFactorManager<String, Users, SecretKeys, Counting>;

/// Counts how many passwords were really compared with a stored hash.
#[derive(Debug, Clone)]
pub(crate) struct Counting(pub(crate) FastHasher, pub(crate) Arc<AtomicUsize>, pub(crate) u64);
impl PasswordHasher for Counting {
	fn hash_password(&self, password: &str) -> Result<String, String> {
		self.0.hash_password(password)
	}
	fn verify_password(&self, p: &str, h: &str) -> Result<PasswordVerificationResult, String> {
		self.1.fetch_add(1, Ordering::SeqCst);
		if self.2 > 0 {
			std::thread::sleep(std::time::Duration::from_millis(self.2));
		}
		self.0.verify_password(p, h)
	}
}

pub(crate) fn name() -> &'static str {
	Db::NAME
}

pub(crate) fn managers_with(
	pool: &Pool<Db>,
	options: IdentityOptions,
	slow_ms: u64,
) -> (SignIn, TwoFactor, Arc<AtomicUsize>) {
	let count = Arc::new(AtomicUsize::new(0));
	let hasher = Counting(fast_hasher(), count.clone(), slow_ms);
	let users = UserAccountManager::new(Users::new(pool.clone()));
	let sign_in = SignInManager::new(users, hasher, options);
	let keys = SecretKeys::new("a", &std::array::from_fn(|i| i as u8)).unwrap();
	let two_factor = TwoFactorManager::new(sign_in.clone(), keys, "RT");
	(sign_in, two_factor, count)
}

pub(crate) fn managers(pool: &Pool<Db>) -> (SignIn, TwoFactor) {
	let (a, b, _) = managers_with(pool, IdentityOptions::default(), 0);
	(a, b)
}

pub(crate) fn now() -> i64 {
	SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

pub(crate) async fn run(pool: &Pool<Db>, sql: impl Into<String>) {
	sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into())).execute(pool).await.unwrap();
}

/// `level` is SQL that sets the isolation level for the connection, or empty.
pub(crate) async fn wide_pool(db: &TestDb, size: u32, level: &'static str) -> Pool<Db> {
	let options = db.pool.connect_options().as_ref().clone();
	PoolOptions::<Db>::new()
		.max_connections(size)
		.after_connect(move |connection, _| {
			Box::pin(async move {
				if !level.is_empty() {
					sqlx::raw_sql(level).execute(connection).await?;
				}
				Ok(())
			})
		})
		.connect_with(options)
		.await
		.unwrap()
}

pub(crate) async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	sign_in.identity_manager().create(&mut user, PASSWORD).await.unwrap();
	user
}

pub(crate) async fn reload(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	sign_in.identity_manager().find_by_id(&user.id).await.unwrap().unwrap()
}

/// What the owner's sign-in gives, and what a thief steals.
pub(crate) async fn session(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let start = SessionStart::new([AuthMethod::Password]);
	sign_in.create_session_with(user, start).await.unwrap()
}

pub(crate) fn base32(text: &str) -> Vec<u8> {
	let (mut bits, mut count, mut out) = (0_u32, 0, Vec::new());
	for c in text.bytes() {
		let v = if c.is_ascii_uppercase() { c - b'A' } else { c - b'2' + 26 };
		bits = (bits << 5) | u32::from(v);
		count += 5;
		if count >= 8 {
			count -= 8;
			out.push((bits >> count) as u8);
			bits &= (1 << count) - 1;
		}
	}
	out
}

pub(crate) fn totp(secret: &str) -> String {
	code_at(&base32(secret), step_at(now()))
}

pub(crate) fn wrong_code(secret: &str) -> String {
	let step = step_at(now());
	let near: Vec<_> = (step - 3..=step + 9).map(|s| code_at(&base32(secret), s)).collect();
	(0..100).map(|i| format!("{i:06}")).find(|c| !near.contains(c)).unwrap()
}

pub(crate) async fn forget_step(pool: &Pool<Db>, user: &UserAccount<String>) {
	run(pool, format!("UPDATE user_totp SET last_used_step = NULL WHERE user_id = '{}'", user.id)).await;
}

/// A user with two-factor on: secret, recovery codes and a session.
pub(crate) async fn with_two_factor(
	sign_in: &SignIn,
	two_factor: &TwoFactor,
	name: &str,
) -> (UserAccount<String>, String, Vec<SecretToken>, SecretToken) {
	let user = register(sign_in, name).await;
	let s = session(sign_in, &user).await;
	let e = two_factor.begin_enrollment(s.expose(), PASSWORD, None).await.unwrap();
	let secret = e.secret.expose().to_owned();
	let on = two_factor.confirm_enrollment(s.expose(), &totp(&secret)).await.unwrap();
	(reload(sign_in, &user).await, secret, on.recovery_codes, on.session)
}

/// A complete sign-in of a user with two-factor on.
pub(crate) async fn sign_in_2fa(
	sign_in: &SignIn,
	two_factor: &TwoFactor,
	name: &str,
	factor: SecondFactor<'_>,
) -> Result<SecretToken, String> {
	let attempt = sign_in.authenticate(name, PASSWORD, true).await.unwrap();
	let user = attempt.needs_second_factor.ok_or("password refused")?;
	let challenge = two_factor.start_challenge(&user).await.unwrap();
	let done = two_factor.complete_sign_in(challenge.expose(), factor, false).await.unwrap();
	done.session.ok_or_else(|| format!("{:?}", done.failure))
}
