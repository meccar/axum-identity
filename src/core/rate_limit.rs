//! Limits on how often something may be tried. Independent of any web framework.
//!
//! A rate limit protects the service from load, floods of mail and guessing across many accounts. It
//! may be lost at a restart, so no credential relies on it: what protects a password is the lockout,
//! which is in the database.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::{Future, ready};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::core::normalization::{LONGEST_LOOKUP, normalize};

/// How often one key may be used: `count` times at once, and after that once every
/// `period / count`.
///
/// So in the first period, up to twice `count` can pass: those saved up, and those that become free
/// meanwhile. In the long run it is `count` for each period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
	count: u32,
	period: Duration,
}

impl Quota {
	/// # Panics
	/// Panics if `count` or `period` is zero. In a constant, that is a compiler error.
	#[must_use]
	pub const fn new(count: u32, period: Duration) -> Self {
		assert!(count > 0, "a quota allows at least one use");
		assert!(!period.is_zero(), "a quota has a period");
		Self { count, period }
	}

	#[must_use]
	pub const fn per_hour(count: u32) -> Self {
		Self::new(count, Duration::from_secs(3600))
	}

	#[must_use]
	pub const fn count(self) -> u32 {
		self.count
	}

	#[must_use]
	pub const fn period(self) -> Duration {
		self.period
	}

	/// The time after which one more use is free, in nanoseconds.
	fn interval(self) -> u64 {
		let interval = self.period.as_nanos() / u128::from(self.count);
		u64::try_from(interval).unwrap_or(u64::MAX).max(1)
	}
}

/// What a limit is about. Each action counts for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LimitedAction {
	SignIn,
	Registration,
	EmailConfirmation,
	PasswordResetRequest,
	PasswordResetUse,
	/// For signed-in users: limit it by session ID ([`SessionInfo::id`](crate::SessionInfo::id)), after
	/// the session was checked. By address, others there could use it up, and by user ID a thief with a
	/// stolen session.
	PasswordChange,
	/// The answer tells whether someone else has the address. Limit it by user ID, so
	/// that signing in again gives no more answers.
	EmailChange,
	/// Codes for a second factor. The exact limits are in the database: this one saves work.
	SecondFactor,
}

impl LimitedAction {
	/// Part of the keys, which several versions may share. Never change one.
	const fn as_str(self) -> &'static str {
		match self {
			Self::SignIn => "sign-in",
			Self::Registration => "registration",
			Self::EmailConfirmation => "email-confirmation",
			Self::PasswordResetRequest => "password-reset-request",
			Self::PasswordResetUse => "password-reset-use",
			Self::PasswordChange => "password-change",
			Self::EmailChange => "email-change",
			Self::SecondFactor => "second-factor",
		}
	}
}

/// Whose uses are counted together: a hash of an action with an address, an account name or both.
///
/// The hash keeps every key short, whatever was typed in, and names out of casual view. It does not
/// make them anonymous, because names and addresses can be guessed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LimitKey([u8; 32]);

/// The name as it is compared, or as typed in if it is too long to be one.
fn normalized(account: &str) -> Cow<'_, str> {
	if account.len() > LONGEST_LOOKUP {
		account.into()
	} else {
		normalize(account).into()
	}
}

impl LimitKey {
	fn new(action: LimitedAction, kind: &str, parts: &[&[u8]]) -> Self {
		let mut hasher = Sha256::new();
		for part in [action.as_str().as_bytes(), kind.as_bytes()]
			.iter()
			.chain(parts)
		{
			// With the length, no two lists of parts give the same input.
			hasher.update((part.len() as u64).to_be_bytes());
			hasher.update(part);
		}
		Self(hasher.finalize().into())
	}

	/// An IPv6 address counts by its /64 network, because one customer usually has all of it.
	#[must_use]
	pub fn address(action: LimitedAction, address: IpAddr) -> Self {
		Self::new(action, "address", &[&network(address)])
	}

	/// `account` is what was typed in, whether or not such a user exists. Names that sign the same
	/// user in count together.
	#[must_use]
	pub fn account(action: LimitedAction, account: &str) -> Self {
		Self::new(action, "account", &[normalized(account).as_bytes()])
	}

	/// See [`Self::address`] and [`Self::account`].
	#[must_use]
	pub fn address_and_account(action: LimitedAction, address: IpAddr, account: &str) -> Self {
		let account = normalized(account);
		Self::new(action, "both", &[&network(address), account.as_bytes()])
	}

	/// For limiters that store it elsewhere.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8; 32] {
		&self.0
	}
}

impl fmt::Debug for LimitKey {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "LimitKey({:02x?}..)", &self.0[..4])
	}
}

fn network(address: IpAddr) -> [u8; 16] {
	match address.to_canonical() {
		IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
		IpAddr::V6(address) => {
			let [a, b, c, d, ..] = address.segments();
			Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).octets()
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a limit works only if the action is refused"]
pub enum Decision {
	Allowed,
	Limited { retry_after: Duration },
}

/// Counts uses. [`InMemoryRateLimiter`] is one.
pub trait RateLimiter: Clone + Send + Sync + 'static {
	/// Uses `key` once if `quota` allows it. Checking and counting must be one atomic step, and a
	/// refused use must not count.
	///
	/// There is no error on purpose. A limiter that depends on another server must decide by itself
	/// when it cannot reach it, within a short time. Refusing everyone would turn its failure into one
	/// of every sign-in, so fall back to an [`InMemoryRateLimiter`] and report it.
	fn acquire(&self, key: &LimitKey, quota: Quota) -> impl Future<Output = Decision> + Send;
}

/// The limits for one action. `None` means no limit of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActionLimits {
	pub address: Option<Quota>,
	pub address_and_account: Option<Quota>,
	/// Keep it generous: whoever knows a name can use it up, and keep its owner out.
	pub account: Option<Quota>,
}

impl ActionLimits {
	/// Values to start with. No standard prescribes them, so adjust them to your traffic. Many people
	/// can share one address, in an office or a mobile network. There is always one for the address, so
	/// that `web::limit::AddressLimit::suggested` never lets everything through.
	#[must_use]
	pub const fn suggested(action: LimitedAction) -> Self {
		let (address, address_and_account, account) = match action {
			LimitedAction::SignIn => (
				Quota::new(60, Duration::from_secs(300)),
				Some(Quota::per_hour(10)),
				Some(Quota::per_hour(50)),
			),
			LimitedAction::Registration => (Quota::per_hour(10), None, None),
			LimitedAction::SecondFactor => (Quota::new(30, Duration::from_secs(300)), None, None),
			LimitedAction::PasswordResetRequest => {
				(Quota::per_hour(20), None, Some(Quota::per_hour(3)))
			}
			LimitedAction::EmailConfirmation | LimitedAction::PasswordResetUse => {
				(Quota::per_hour(20), None, None)
			}
			// By session or user ID, and for everyone signed in at the address together.
			LimitedAction::PasswordChange | LimitedAction::EmailChange => {
				(Quota::per_hour(60), None, Some(Quota::per_hour(10)))
			}
		};
		Self {
			address: Some(address),
			address_and_account,
			account,
		}
	}

	/// Counts one use by an address. Call it first, before reading the request any further.
	pub async fn acquire_address(
		&self,
		limiter: &impl RateLimiter,
		action: LimitedAction,
		address: IpAddr,
	) -> Decision {
		match self.address {
			Some(quota) => {
				let key = LimitKey::address(action, address);
				limiter.acquire(&key, quota).await
			}
			None => Decision::Allowed,
		}
	}

	/// Counts one use of `account`, as it was typed in, from `address`. Call it **before** looking for
	/// the user or hashing a password. Then it saves the work, and says nothing about who exists.
	///
	/// The limit for both comes first, so that one address can use up only a part of the one for the
	/// account.
	pub async fn acquire_account(
		&self,
		limiter: &impl RateLimiter,
		action: LimitedAction,
		address: IpAddr,
		account: &str,
	) -> Decision {
		if let Some(quota) = self.address_and_account {
			let key = LimitKey::address_and_account(action, address, account);
			let decision = limiter.acquire(&key, quota).await;
			if decision != Decision::Allowed {
				return decision;
			}
		}
		match self.account {
			Some(quota) => {
				let key = LimitKey::account(action, account);
				limiter.acquire(&key, quota).await
			}
			None => Decision::Allowed,
		}
	}
}

/// How many parts the table has, each with a lock of its own.
const PARTS: usize = 16;

/// Counts in the memory of this process. Clones share the counts, so create one and clone it.
///
/// Several instances of an application each count for themselves, so together they allow a multiple.
/// A restart forgets everything.
///
/// It holds a fixed number of keys at most. When it is full, the quota with the most keys gives up the
/// one that is closest to being free again. So a flood of keys for one action hardly touches the
/// limits of another, and does not free a key that has reached its limit. Under a flood of keys with
/// the **same** quota, one that was used only a little can be forgotten and start again: choose a
/// maximum well above the number of clients you expect.
///
/// Use few different quotas, and always the same one for a key. With another, it counts anew.
#[derive(Clone)]
pub struct InMemoryRateLimiter {
	parts: Arc<[Mutex<Part>]>,
	keys_per_part: usize,
	/// Random for each process. Otherwise, someone could choose keys that all fall into one part.
	hasher: RandomState,
	start: Instant,
}

impl InMemoryRateLimiter {
	/// `max_keys` keys take roughly 200 bytes each. Zero counts as one.
	#[must_use]
	pub fn new(max_keys: usize) -> Self {
		let parts = max_keys.clamp(1, PARTS);
		Self {
			parts: (0..parts).map(|_| Mutex::default()).collect(),
			keys_per_part: (max_keys / parts).max(1),
			hasher: RandomState::new(),
			start: Instant::now(),
		}
	}

	/// How many keys are counted at the moment. Some of them may be free again.
	#[must_use]
	pub fn len(&self) -> usize {
		let len = |part: &Mutex<Part>| lock(part).len;
		self.parts.iter().map(len).sum()
	}

	#[must_use]
	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}

	/// `now` is the time since the limiter was made, in nanoseconds.
	fn acquire_at(&self, key: LimitKey, quota: Quota, now: u64) -> Decision {
		let part = self.hasher.hash_one(key) % self.parts.len() as u64;
		#[allow(clippy::cast_possible_truncation)] // less than PARTS
		let part = &self.parts[part as usize];
		lock(part).acquire(key, quota, now, self.keys_per_part)
	}
}

impl Default for InMemoryRateLimiter {
	fn default() -> Self {
		Self::new(100_000)
	}
}

impl fmt::Debug for InMemoryRateLimiter {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("InMemoryRateLimiter")
			.field("len", &self.len())
			.finish_non_exhaustive()
	}
}

impl RateLimiter for InMemoryRateLimiter {
	fn acquire(&self, key: &LimitKey, quota: Quota) -> impl Future<Output = Decision> + Send {
		let now = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
		ready(self.acquire_at(*key, quota, now))
	}
}

/// No statement below can panic half way, so a poisoned lock is still good.
fn lock(part: &Mutex<Part>) -> std::sync::MutexGuard<'_, Part> {
	part.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The keys of one lock, in a table for each quota.
///
/// Within one quota, the key that is free again first has the least to remember. Between quotas, the
/// times say nothing: one use of 3 per hour is remembered for longer than 60 uses in 5 minutes. With
/// one table, many keys of the first kind would push out all of the second.
#[derive(Default)]
struct Part {
	tables: Vec<Table>,
	len: usize,
}

impl Part {
	fn acquire(&mut self, key: LimitKey, quota: Quota, now: u64, max_keys: usize) -> Decision {
		// Two for each new one, so that keys nobody uses any more go away.
		for table in &mut self.tables {
			for _ in 0..2 {
				if table.first().is_some_and(|time| time <= now) {
					table.forget_first();
					self.len -= 1;
				}
			}
		}
		let known = |table: &Table| table.quota == quota && table.free_at.contains_key(&key);
		// Makes room first, so that the new key itself is never the one that goes.
		if self.len >= max_keys && !self.tables.iter().any(known) {
			let largest = self.tables.iter_mut().max_by_key(|table| table.len());
			if let Some(table) = largest {
				table.forget_first();
				self.len -= 1;
			}
		}
		self.tables.retain(|table| table.len() > 0);
		let position = self.tables.iter().position(|table| table.quota == quota);
		let position = position.unwrap_or_else(|| {
			self.tables.push(Table::new(quota));
			self.tables.len() - 1
		});
		let table = &mut self.tables[position];
		let before = table.len();
		let decision = table.acquire(key, now);
		self.len += table.len() - before;
		decision
	}
}

/// The algorithm is GCRA: for each key, one time at which all its uses are free again.
struct Table {
	quota: Quota,
	free_at: HashMap<LimitKey, u64>,
	/// The same entries, to find those that are free first.
	by_time: BTreeSet<(u64, LimitKey)>,
}

impl Table {
	fn new(quota: Quota) -> Self {
		Self {
			quota,
			free_at: HashMap::new(),
			by_time: BTreeSet::new(),
		}
	}

	fn len(&self) -> usize {
		self.free_at.len()
	}

	fn first(&self) -> Option<u64> {
		self.by_time.first().map(|(time, _)| *time)
	}

	fn forget_first(&mut self) {
		if let Some((_, key)) = self.by_time.pop_first() {
			self.free_at.remove(&key);
		}
	}

	fn acquire(&mut self, key: LimitKey, now: u64) -> Decision {
		let old = self.free_at.get(&key).copied();
		let free_at = old.unwrap_or(now).max(now);
		let interval = self.quota.interval();
		let saved_up = interval.saturating_mul(u64::from(self.quota.count - 1));
		let wait = (free_at - now).saturating_sub(saved_up);
		if wait > 0 {
			let retry_after = Duration::from_nanos(wait);
			return Decision::Limited { retry_after };
		}
		if let Some(old) = old {
			self.by_time.remove(&(old, key));
		}
		let free_at = free_at.saturating_add(interval);
		self.free_at.insert(key, free_at);
		self.by_time.insert((free_at, key));
		Decision::Allowed
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const SECOND: u64 = 1_000_000_000;
	const QUOTA: Quota = Quota::new(3, Duration::from_secs(30));

	fn key(name: &str) -> LimitKey {
		LimitKey::account(LimitedAction::SignIn, name)
	}

	fn limited(seconds: u64) -> Decision {
		let retry_after = Duration::from_secs(seconds);
		Decision::Limited { retry_after }
	}

	#[test]
	fn uses_are_saved_up_and_come_back_one_by_one() {
		let limiter = InMemoryRateLimiter::default();
		let at = |seconds| limiter.acquire_at(key("a"), QUOTA, seconds * SECOND);
		for _ in 0..3 {
			assert_eq!(at(100), Decision::Allowed);
		}
		// Asking again and again does not make it later.
		for _ in 0..3 {
			assert_eq!(at(100), limited(10));
		}
		assert_eq!(at(109), limited(1));
		assert_eq!(at(110), Decision::Allowed);
		assert_eq!(at(110), limited(10));
		// Never more than the quota, however long nobody came.
		for _ in 0..3 {
			assert_eq!(at(10_000), Decision::Allowed);
		}
		assert_eq!(at(10_000), limited(10));
		assert_eq!(
			limiter.acquire_at(key("b"), QUOTA, 10_000 * SECOND),
			Decision::Allowed
		);
	}

	#[test]
	fn extreme_quotas_work() {
		let limiter = InMemoryRateLimiter::default();
		let rare = Quota::new(1, Duration::MAX);
		let often = Quota::new(u32::MAX, Duration::from_nanos(1));
		assert_eq!(limiter.acquire_at(key("a"), rare, 5), Decision::Allowed);
		assert_ne!(limiter.acquire_at(key("a"), rare, 6), Decision::Allowed);
		assert_eq!(limiter.acquire_at(key("b"), often, 5), Decision::Allowed);
	}

	#[test]
	fn a_million_keys_do_not_exceed_the_maximum_or_free_a_limited_one() {
		let limiter = InMemoryRateLimiter::new(1000);
		for _ in 0..3 {
			let _ = limiter.acquire_at(key("victim"), QUOTA, 0);
		}
		let mut most = 0;
		for i in 0..1_000_000_u32 {
			let mut bytes = [0; 32];
			bytes[..4].copy_from_slice(&i.to_le_bytes());
			let _ = limiter.acquire_at(LimitKey(bytes), QUOTA, 1);
			if i % 10_000 == 0 {
				most = most.max(limiter.len());
			}
		}
		assert!(
			most.max(limiter.len()) <= 1000 && limiter.len() > 900,
			"{most}"
		);
		assert_ne!(
			limiter.acquire_at(key("victim"), QUOTA, 1),
			Decision::Allowed
		);
		for max_keys in [0, 1, 17] {
			let small = InMemoryRateLimiter::new(max_keys);
			for i in 0..100 {
				let _ = small.acquire_at(key(&i.to_string()), QUOTA, 0);
			}
			assert!((1..=max_keys.max(1)).contains(&small.len()), "{max_keys}");
		}
	}

	/// One use of a rare action is remembered for longer than a used-up quota of a frequent one.
	#[test]
	fn a_flood_of_one_action_does_not_lift_the_limits_of_another() {
		let often = Quota::new(60, Duration::from_secs(300));
		let rare = Quota::per_hour(3);
		let limiter = InMemoryRateLimiter::new(1000);
		let sign_ins = |name: &str| {
			let uses = (0..100).filter(|_| {
				let decision = limiter.acquire_at(key(name), often, SECOND);
				decision == Decision::Allowed
			});
			uses.count()
		};
		assert_eq!(sign_ins("before"), 60);
		for i in 0..10_000 {
			let invented = LimitKey::account(LimitedAction::PasswordResetRequest, &i.to_string());
			let _ = limiter.acquire_at(invented, rare, SECOND);
		}
		assert_eq!(sign_ins("before"), 0);
		assert_eq!(sign_ins("after"), 60);
		assert_eq!(sign_ins("after"), 0);
		assert!(limiter.len() <= 1000, "{}", limiter.len());
	}

	/// Those that were used twice are free later than one that is used for the first time.
	#[test]
	fn a_new_key_counts_when_all_places_are_taken() {
		let limiter = InMemoryRateLimiter::new(1000);
		for i in 0..10_000 {
			for _ in 0..2 {
				let _ = limiter.acquire_at(key(&i.to_string()), QUOTA, 0);
			}
		}
		for i in 0..4 {
			let decision = limiter.acquire_at(key("new"), QUOTA, 0);
			assert_eq!(decision == Decision::Allowed, i < 3, "{i}");
		}
	}

	#[test]
	fn keys_that_are_free_again_go_away() {
		let limiter = InMemoryRateLimiter::default();
		for i in 0..1000 {
			let _ = limiter.acquire_at(key(&i.to_string()), QUOTA, 0);
		}
		assert_eq!(limiter.len(), 1000);
		// Somebody else goes on, with a key in each part of the table.
		let often = Quota::new(1000, Duration::from_secs(1));
		for i in 0..100_000 {
			let other = key(&format!("other {}", i % 500));
			let _ = limiter.acquire_at(other, often, 60 * SECOND);
		}
		assert!(limiter.len() <= 500, "{}", limiter.len());
	}

	#[test]
	fn keys_separate_what_differs_and_join_what_is_the_same() {
		use LimitedAction::{Registration, SignIn};
		let ip = |text: &str| text.parse::<IpAddr>().unwrap();
		let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
		let different = std::collections::HashSet::from([
			LimitKey::address(SignIn, a),
			LimitKey::address(SignIn, b),
			LimitKey::address(Registration, a),
			LimitKey::account(SignIn, "alice"),
			LimitKey::account(SignIn, "192.0.2.1"),
			LimitKey::account(SignIn, "al\u{131}ce"),
			LimitKey::address_and_account(SignIn, a, "alice"),
			LimitKey::address_and_account(SignIn, b, "alice"),
			LimitKey::address_and_account(SignIn, a, "bob"),
			LimitKey::address(SignIn, ip("2001:db8:0:1::1")),
			LimitKey::address(SignIn, ip("2001:db8:0:2::1")),
		]);
		assert_eq!(different.len(), 11);
		assert_eq!(
			LimitKey::account(SignIn, " ALICE "),
			LimitKey::account(SignIn, "alice")
		);
		assert_eq!(
			LimitKey::address(SignIn, ip("::ffff:192.0.2.1")),
			LimitKey::address(SignIn, a)
		);
		assert_eq!(
			LimitKey::address(SignIn, ip("2001:db8:0:1:ffff::9")),
			LimitKey::address(SignIn, ip("2001:db8:0:1::1"))
		);
		assert!(format!("{:?}", LimitKey::account(SignIn, "alice")).len() < 32);
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn of_a_hundred_parallel_uses_exactly_the_quota_passes() {
		let limiter = InMemoryRateLimiter::default();
		let mut uses = tokio::task::JoinSet::new();
		for _ in 0..100 {
			let limiter = limiter.clone();
			uses.spawn(async move { limiter.acquire(&key("a"), Quota::per_hour(10)).await });
		}
		let decisions = uses.join_all().await;
		let allowed = decisions.iter().filter(|d| **d == Decision::Allowed);
		assert_eq!(allowed.count(), 10);
	}

	#[tokio::test]
	async fn one_address_uses_up_only_a_part_of_an_account() {
		let limiter = InMemoryRateLimiter::default();
		let action = LimitedAction::SignIn;
		let limits = ActionLimits::suggested(action);
		let stranger: IpAddr = "192.0.2.1".parse().unwrap();
		let owner: IpAddr = "192.0.2.2".parse().unwrap();
		let mut allowed = 0;
		for _ in 0..100 {
			let decision = limits.acquire_account(&limiter, action, stranger, "alice");
			allowed += u32::from(decision.await == Decision::Allowed);
		}
		assert_eq!(allowed, 10);
		let decision = limits.acquire_account(&limiter, action, owner, "alice");
		assert_eq!(decision.await, Decision::Allowed);
		// Many addresses together reach the limit of the account.
		for i in 0..60 {
			let address = IpAddr::from([198, 51, 100, i]);
			let decision = limits.acquire_account(&limiter, action, address, "alice");
			assert_eq!(decision.await == Decision::Allowed, i < 39, "{i}");
		}
		for i in 0..61 {
			let decision = limits.acquire_address(&limiter, action, stranger).await;
			assert_eq!(decision == Decision::Allowed, i < 60, "{i}");
		}
		assert_eq!(
			ActionLimits::default()
				.acquire_address(&limiter, action, stranger)
				.await,
			Decision::Allowed
		);
	}
}
