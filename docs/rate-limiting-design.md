# Rate limiting design (W-14)

Limits how often something may be tried, by account, address or both. **W-14a, everything but Redis, is implemented.** W-14b, Redis, is planned. How to use it: [README](../README.md#rate-limits). Overview: [authentication-architecture.md](authentication-architecture.md).

## Rate limiting is not lockout

| | Account lockout | Rate limiting |
| --- | --- | --- |
| Protects | One account from guessing | The service from load, mail floods and guessing across many accounts |
| Counts | Wrong passwords | All attempts, right or wrong |
| Key | User ID | Address, submitted account name, or both |
| Stored in | `user_accounts`, exact | Memory or Redis. May be lost |
| When reached | Even the right password is refused, with the usual answer | 429 with `Retry-After` |
| If it fails | The sign-in fails | In memory, it cannot. Redis will fall back to memory |

**No credential may rely on the rate limiter alone.** Limits that protect passwords and codes stay in the database.

## Before this work

| Part | Status |
| --- | --- |
| Lockout after 5 failures for 5 minutes, exact under parallel attempts | Verified |
| Limit on simultaneous password hashes | Verified |
| Limit on hashes waiting | Added with M1 |
| Any limit by address or action | Missing |

`generate_password_reset_token` adds a row on every call. The host is told to limit it.

## What is left

- A limiter that several instances share (W-14b).
- The actions of W-15.
- A load test with more sign-ins than the machine can hash.
- `Forwarded` (RFC 7239) is not read, only `X-Forwarded-For`.

## Security requirements

1. Checking and counting are one atomic operation for each key.
2. The answer is the same for known and unknown accounts. The key is the name as submitted, normalized, whether or not it exists.
3. The check comes **before** hashing, or it does not reduce load.
4. The client address comes from the connection. Forwarding headers count only from proxies the host has listed.
5. Keys hold a hash of the name or address. This keeps them short and out of casual view. It is not anonymous: addresses can be guessed.
6. Memory use has a limit, whatever keys an attacker invents.
7. A limit for an account alone is generous, so that a stranger cannot easily shut someone out.

## Proposed architecture

### Interface

```rust,ignore
// In `core::rate_limit`. No dependency.
pub trait RateLimiter: Clone + Send + Sync + 'static {
    fn acquire(&self, key: &LimitKey, quota: Quota) -> impl Future<Output = Decision> + Send;
}
pub enum Decision { Allowed, Limited { retry_after: Duration } }
pub enum LimitedAction { SignIn, Registration, EmailConfirmation, PasswordResetRequest, PasswordResetUse, PasswordChange, EmailChange }
```

There is no error type on purpose: a limiter that depends on a server has to fall back by itself, instead of leaving that to every caller.

A combined check asks for several keys in turn and stops at the first refusal. Keys already counted stay counted. That is slightly strict, and avoids scripts across keys, which a Redis cluster does not allow in general.

### Algorithm

GCRA, a form of token bucket. It stores one time per key, allows a burst, and knows exactly when to try again. In the long run it lets through the quota. After a pause, up to twice as much can pass within one period: what was saved up, and what becomes free meanwhile.

### Implementations

| Implementation | For | Atomic through | Time from |
| --- | --- | --- | --- |
| In memory, always there | Development, tests, single instance, fallback | A lock per part of the map | Monotonic clock, replaceable in tests |
| Redis, feature `redis` | Several instances | One Lua script per key, with expiry | The Redis server, so instance clocks do not matter |
| Database | **Not in the first version** | - | Adds a write to every request, to protect mostly the database |

Several instances without Redis each apply the limit, so the total is the limit times their number. That is acceptable for load, and no credential depends on it.

**In-memory size:** a fixed maximum of keys. The default is 100,000 keys of about 200 bytes, in 16 parts with a lock each. Which part a key falls into is random for each process, so nobody can aim at one.

Each quota has its own table. When a part is full, its largest table gives up the key that is closest to being free again. One table for all would not do: a single use of "3 per hour" is remembered for 20 minutes, a used-up "60 per 5 minutes" for 5, so invented reset requests would push out every sign-in limit.

**What is left:** a flood of keys with the *same* quota can make the limiter forget keys that were used only a little. Choose a maximum well above the number of clients you expect.

**Redis failure:** after a short timeout the in-memory limiter decides, and the host's log gets an event ([PD-6](authentication-architecture.md#decisions-needed)). Refusing everyone would turn a Redis outage into a sign-in outage.

### Starting policies

Suggestions to tune with real traffic. No source prescribes these numbers.

| Action | Address and account | Account | Address |
| --- | --- | --- | --- |
| Sign-in | 10 per hour | 50 per hour | 60 per 5 minutes |
| Registration | - | - | 10 per hour |
| Password reset request | - | 3 per hour | 20 per hour |
| Password reset use | - | - | 20 per hour |
| Email confirmation | - | - | 20 per hour |
| Email change in a session | - | 10 per hour, by user ID | 60 per hour |
| Second factor | - | Exact limits in the database | 30 per 5 minutes |
| External start and callback (W-15) | - | - | 60 per 5 minutes |
| Password change | - | Exact limit [in the session](session-security-design.md#fresh-proof), and 10 per hour by session ID | 60 per hour |

- The order is address, then pair, then account. One address alone therefore uses up at most a fifth of an account's limit.
- A **password reset request** over the account limit gets the usual 202 and sends no mail.
- An IPv6 address counts by its /64 network, because one customer usually has all of it.
- Many people can share one IPv4 address, in an office or mobile network. That is why the address limits are high.

### Where it is applied

- The middleware `web::limit::client_address` works out the address: the connection's. Only if that is a listed proxy, `X-Forwarded-For` is read **from the right**, and the first address that is not a listed proxy counts. Everything to its left can be forged.
- Without an address, because the server was not told to pass it on, every request gets 500. A limit that silently does nothing would be worse.
- The middleware `limit_address` applies address limits by route. For `PasswordChange` and `EmailChange` it counts only requests with a session, and answers 401 to others. Strangers at the same address could otherwise use the limit up. It has to be inside `authenticate_with` for that, and the wrong order lets nobody through.
- Account limits need the request body, so the handler calls `ActionLimits::acquire_account` **before** `authenticate`. [`examples/browser_app.rs`](../examples/browser_app.rs) shows it.
- The managers do not limit by themselves. They do not know the address, and a hidden limit would surprise hosts that have one.

### Bounded hashing queue (milestone item F-2)

`HashingOptions::max_waiting`: when that many hashes wait, the next fails at once with `IdentityError::Busy`, answered with 503 and `Retry-After`. It must fail alike for known and unknown users. That needs care: `SignInManager` now treats every hasher error as a damaged hash and hashes again, which would turn a full queue into "wrong password" for known users only. So the pool now returns a typed error, and sign-in passes `Busy` on at once, with no second hash and no counted failure.

## Public API changes

Only additions, apart from `IdentityError::Busy`, which F-2 prepares by making the enum `#[non_exhaustive]`.

## Database schema changes

None.

## Cargo features and dependencies

Feature `redis`, off by default: `redis` 1.8 (BSD-3-Clause, Rust 1.88). The in-memory limiter needs nothing.

`governor` was considered for it. A fixed maximum of keys and quotas chosen per call would need code around it, and both implementations should share one definition and one set of tests.

## Backward compatibility

Nothing is limited until the host sets it up. The hashing queue gets a high maximum by default, stated in the upgrade guide.

## Testing strategy

- One set of tests for both implementations, as the stores have now: burst, refill, exact `retry_after`, separate keys, 100 parallel requests of which exactly the quota passes.
- Redis: two clients at once, connection lost in the middle, slow server, keys expire. CI needs a Redis service, and a missing one must fail the run, as for the databases.
- Forged `X-Forwarded-For`: from outside, through a listed proxy, several headers, IPv6.
- Known and unknown accounts get the same answers in the same order.
- Overload: many more sign-ins than the machine can hash. Memory stays bounded and other requests are served.

## Acceptance criteria

- [x] Of 100 parallel requests with a quota of 10, exactly 10 pass, in memory.
- [ ] The same with two Redis clients (W-14b).
- [x] A limited sign-in runs no hash and no query.
- [x] Known and unknown accounts cannot be told apart by a limit.
- [x] A forged forwarding header does not change the key.
- [ ] With Redis stopped, sign-in works and local limits apply (W-14b).
- [x] One million different keys do not exceed the set maximum, and a flood for one action does not lift the limits of another.
- [ ] `core` builds without Redis, checked in CI.

## Dependencies on other workstreams

The interface and in-memory limiter need only F-2, so they can be built alongside W-13. Redis can come last. W-15 adds actions, and does not wait for it.
