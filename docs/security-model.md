# Security model

Audited at commit `6e110b8` and updated with each fix since. "Tested" findings were reproduced by running the crate; "by reading" ones were not.

**The crate is not ready for production authentication.** SEC-2 is critical and still open: anyone who reads a security stamp can reset that password. The remaining work is in [implementation-roadmap.md](implementation-roadmap.md).

## Scope

The crate stores credentials and decides whether a sign-in should succeed. The host application is responsible for everything else:

| Crate | Host application |
| --- | --- |
| Password hashing and policy | TLS, CSRF protection, request size limits |
| Lockout counting | Rate limiting by IP address and overall |
| Sign-in verdict and the user it applies to | Sessions, cookies, bearer tokens, sign-out |
| Checking a session's security stamp when asked | Asking on each request |
| Generic HTTP error messages | Authorization checks on every call |
| Storing flags, claims, roles, tokens | Verifying ownership of an email or phone |

Manager methods do no authorization. For example, anyone who can reach `set_password` can change a password without the old one.

## Assets

| Asset | Storage | Exposure to watch |
| --- | --- | --- |
| Password | Never stored | Request logs in the host |
| `password_hash` | Argon2id PHC string | In `Serialize` and `Debug` output of `UserAccount` (SEC-4) |
| `security_stamp` | Plain text | Same, and it works as a reset token (SEC-2) |
| `user_tokens.value` | Plain text | Database readers; `Serialize` and `Debug` output |

## Protections in place

- Argon2id with 19 MiB, 2 iterations, parallelism 1 and a random 16-byte salt. Memory, iteration and parallelism settings are stored per hash, and a change triggers a rehash at sign-in (exceptions in SEC-18).
- Legacy bcrypt hashes verify and are upgraded at sign-in.
- All values are bound parameters. Column names from callers are checked against the entity's columns, then quoted.
- Page size is capped at 1000.
- HTTP errors do not include store, SQL or hashing detail.
- Password changes and removal rotate the security stamp.
- A user is saved only if it has not changed since it was loaded, and a sign-in is accepted only if the user has not changed since the password was checked.
- Failed sign-ins are counted in one SQL statement, so parallel guesses all count.
- An administrator's lockout is stored apart from automatic ones and always applies.
- `unsafe` code is forbidden. CI runs `cargo audit`.

## Findings

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| SEC-1 | Fixed for new users | Lockout was off by default. [Existing users need one statement](upgrading.md#steps) | Tested |
| SEC-2 | Critical | Reset token is the security stamp | Tested |
| SEC-3 | High | Sign-in timing reveals which users exist | Tested |
| SEC-4 | High | `UserAccount` serializes its secrets | Tested (`Debug`), by reading (`Serialize`) |
| SEC-5 | Fixed (was critical) | A concurrent sign-in undid a password change, or was accepted with the old password | Tested |
| SEC-6 | Fixed (was medium) | Lockout expiry and format problems | Tested |
| SEC-7 | Medium | Confirmation and stamp gaps | Tested (stamps), by reading (confirmation) |
| SEC-8 | Medium | Password policy gaps | Tested (unique characters), by reading (rest) |
| SEC-9 | Medium | Hashing blocks the async runtime | Tested |
| SEC-10 | Low | `BcryptPasswordHasher` always asks for a rehash | Tested |
| SEC-11 | Fixed (was high) | Parallel guesses bypassed lockout | Tested |
| SEC-12 | Medium | Unicode look-alike email finds another account | Tested |
| SEC-13 | Medium | `Deserialize` lets a caller set protected fields | Tested |
| SEC-14 | Fixed (was high) | An administrator's lockout could be ignored and erased | Tested |
| SEC-15 | Medium | Email validation accepts line breaks and spaces | Tested |
| SEC-16 | High | README quick start has no real authentication | By reading |
| SEC-17 | Low | Claims and logins are removed without an owner check | By reading |
| SEC-18 | Low | Weak or ignored hashing settings | Tested |

MySQL also matches external logins too loosely, which can sign in the wrong user: see DB-10.

### SEC-1: Lockout was off for new users (fixed)

`UserAccount::new` left `lockout_enabled` false and nothing changed it, so passwords could be guessed without limit. `create` now turns it on, unless `lockout.allowed_for_new_users` is false. Users created earlier keep their value: [turn lockout on for them](upgrading.md#steps).

#### Defaults and their cost

| Option | Default | Effect |
| --- | --- | --- |
| `enabled` | `true` | Automatic lockout. An administrator's lockout works either way |
| `allowed_for_new_users` | `true` | Whether `create` turns lockout on |
| `max_failed_attempts` | 5 | |
| `default_lockout_secs` | 300 | At most 1,440 guesses a day per account |

**Lockout lets anyone who knows a user name keep that user out**, with 5 wrong passwords every 5 minutes. A limit per account always has this cost: the crate cannot tell the user from an attacker. These choices keep it small:

- The lockout is short, and failures during it neither extend it nor count towards the next.
- An automatic lockout does not end sessions, so a signed-in user is not affected.
- Guessing cannot stop a signed-in user from changing the password: failures do not change `concurrency_stamp`, and `change_password` ignores an automatic lockout. It does not count wrong passwords either, so limit attempts there.
- An administrator can lift a lockout with `set_lockout_end(None)`.

Alternatives considered:

| Option | Decision |
| --- | --- |
| Longer lockout, or one that grows each time | Not built in. It makes blocking a user cheaper than a fixed one, and 1,440 guesses a day is already little against a password that is not common or reused |
| Limit by IP address | Needed, in the host. The crate never sees the request. It stops one source from guessing across many accounts, which lockout does not, and from locking many users out. Read the address from a trusted proxy header only |
| Limit by account and IP together | Useful in the host, in front of lockout: a source that fails often is refused before it can lock the account |
| CAPTCHA, or a cookie for known devices | Host's choice. A known device can keep a separate allowance, so the user gets in while strangers are limited |

**Recommended:** keep the defaults, pass `lockout_on_failure: true`, limit sign-in attempts by IP address and overall, and block common passwords. If blocking a user would do more harm than guessing, raise `max_failed_attempts` before turning lockout off.

`LockedOut` tells the caller that the account exists (see SEC-3). Show the same message as for a wrong password if that matters.

### SEC-2: Reset token is the security stamp

`reset_password` accepts the current `security_stamp` as the token. It never expires and is not tied to a purpose, it is stored in plain text, and it leaks wherever a `UserAccount` is serialized or logged. It is also compared with `==`, not in constant time.

**Fix:** add a token provider: random, purpose-bound, expiring, single-use, stored only as a hash or signed, and compared in constant time. Until then, do not expose password reset.

### SEC-3: Sign-in timing reveals which users exist

An unknown user name returns before any hashing. Averages over 5 attempts in a debug build: 0.06 ms for an unknown user, 297 ms for a wrong password, 531 ms for a correct one (it is verified twice). `LockedOut` and `NotAllowed` also confirm that an account exists, without a password.

**Fix:** verify against a fixed dummy hash when the user is missing, and reuse the first verification result.

### SEC-4: `UserAccount` serializes its secrets

It derives `Serialize` and `Debug` over `password_hash` and `security_stamp`. Returning `Json(user)` from a handler would publish both, and the stamp alone can reset the password.

**Fix:** skip both fields when serializing and redact them in `Debug`. Until then, always map to a response type.

### SEC-5: A concurrent sign-in undid a password change (fixed)

**Cause.** Two problems with one origin: sign-in worked on a copy of the user that could be old by the time hashing finished.

1. *Lost update.* `update` wrote every column without looking at `concurrency_stamp`. A sign-in in progress wrote its old copy back, with the old password hash and security stamp. A wrong password was enough, so no credentials were needed. On all three databases the old password came back.
2. *Stale verdict.* Nothing was checked again after hashing, so a password that had just been changed or removed, or a user just locked or deleted, still got `Success`. The caller received only that verdict. Loading the user afterwards, to start a session, would return the **new** security stamp, and tie the old password to a session that looks current.

**Fix.**

- `update` writes only if `concurrency_stamp` is still the one that was loaded. Otherwise it returns `ConcurrencyFailure` and writes nothing.
- A sign-in is accepted by one `UPDATE` that requires the same security stamp and concurrency stamp as when the password was checked, and no lockout. If it matches no row, the sign-in starts again from the current user, up to 3 times.
- Failures, resets, lockouts and hash upgrades write only their own columns. A hash is upgraded after the sign-in is accepted, and only if the old hash is still there. This changes no stamp, so repeated sign-ins cannot make a password change fail.
- `SignInManager::authenticate` returns the user that was verified. `validate_security_stamp` tells the host whether a session is still valid.

**Why no explicit transaction or isolation level is needed.** Each check and its write are one statement on one row, which every backend makes atomic. PostgreSQL waits for a concurrent change to commit and evaluates the condition again. MySQL locks the row and reads the latest committed version, even under `REPEATABLE READ`. SQLite allows one writer at a time. No transaction is held open while hashing. Reads and writes must go to the primary, not a replica. This assumes each server's default isolation level: with PostgreSQL set to `REPEATABLE READ` or stricter, parallel sign-ins can fail with a serialization error. On MySQL, keep SQLx's `found_rows` option on, as it is by default: with it off, sign-ins that change no value look refused.

**Not covered.** `UserAccountManager::update` and the stores still write every column without a check, so a stale copy saved there brings an old password back.

**What the host must do.** No database check can prevent a password change between the verdict and the cookie. Build the session from the user that `authenticate` returns, store its `security_stamp`, and call `validate_security_stamp` on each request.

### SEC-6: Lockout expiry and format problems (fixed)

- The count was kept when a lockout started, so the first wrong guess after it ended locked the user again. It now starts from zero.
- `set_lockout_end` accepted text that `is_locked_out` could not read. It now takes Unix seconds as `i64`.
- A correct password cleared the count before two-factor was complete. It no longer does; the host calls `reset_access_failed_count` after the second step.

### SEC-7: Confirmation and stamp gaps

- `confirm_email` and `confirm_phone_number` set the flag without a token.
- Changing email, phone or two-factor does not rotate the security stamp.
- The crate has no sessions, so the stamp protects one only if the host calls `validate_security_stamp`.

### SEC-8: Password policy gaps

- `required_unique_chars` is ignored by `IdentityManager`.
- `required_length` counts bytes, so non-ASCII passwords can pass with fewer characters.
- There is no maximum length, so the host must cap request size. bcrypt uses only the first 72 bytes.

### SEC-9: Hashing blocks the async runtime

Hashing runs on the async worker thread. With 4 workers, 256 simultaneous sign-ins delayed a 1 ms timer by up to 196 ms. **Fix:** use `tokio::task::spawn_blocking` with a concurrency limit.

### SEC-10: `BcryptPasswordHasher` always asks for a rehash

If it is configured as the main hasher, every successful sign-in writes a new bcrypt hash.

### SEC-11: Parallel guesses bypassed lockout (fixed)

**Cause.** The count was read, increased in memory and written back, so parallel failures overwrote each other. All of 200 parallel wrong guesses were answered as ordinary failures, and the account stayed open.

**Fix.** One SQL statement counts and locks. A correct guess is accepted only if the user is not locked at that moment, so guesses already in progress when the limit is reached are refused, right or wrong. They still cost a password hash each: limit concurrent sign-ins in the host.

### SEC-12: Unicode look-alike email finds another account

`to_uppercase` maps dotless `ı` to `I`, so looking up `mıke@x.com` returns `mike@x.com`. A host that sends a reset link to the address as typed sends it to the attacker.

**Fix:** use a normalization that does not fold non-ASCII letters into ASCII, or accept only ASCII by default.

### SEC-13: `Deserialize` lets a caller set protected fields

A handler taking `Json<UserAccount>` and passing it to `create` keeps the caller's ID, `email_confirmed: true`, and a failure count of -2147483648 that defeats lockout.

**Fix:** remove `Deserialize`, or have `create` reset these fields.

### SEC-14: An administrator's lockout could be ignored and erased (fixed)

**Cause.** One column held both kinds of lockout. Clearing the failure count cleared it, five failures replaced a long lockout with a 5-minute one, and it was ignored for users with `lockout_enabled` off.

**Fix.** Two columns with separate rules:

| | Administrator: `lockout_end` | Automatic: `auto_lockout_end` |
| --- | --- | --- |
| Set by | `set_lockout_end(Some(time))` | Reaching `max_failed_attempts` |
| Applies when | Always | Lockout is on for the user and in the options |
| Ends | At its time, or `set_lockout_end(None)` | At its time, a reset, or `set_lockout_end(None)` |
| Failed sign-in | No effect | Can start it |
| `reset_access_failed_count` | No effect | Ends it |
| `update`, also from a stale copy | No effect | No effect |
| Existing sessions | `validate_security_stamp` rejects them | Continue |

`set_lockout_end` works whatever else changed, so a user who keeps saving a profile cannot dodge it. `update` never writes either column.

### SEC-15: Email validation accepts line breaks and spaces

`"a@b.co\r\nBcc: v"` is valid. If the host builds mail headers from it without its own checks, an attacker can add headers.

**Fix:** reject whitespace and control characters.

### SEC-16: README quick start has no real authentication

`Authorization: Bearer alice` signs in as alice. The text calls it an application-provided check and does not say it is a complete bypass.

**Fix:** remove the route until real sessions exist.

### SEC-17: Claims and logins are removed without an owner check

`remove_claim` and `remove_login` take no user ID. A host that passes request IDs straight through lets one user delete another's.

### SEC-18: Weak or ignored hashing settings

- `Argon2Options` accepts very weak values such as 8 KiB and 1 iteration.
- `salt_len` is ignored. Changing `hash_len` does not trigger a rehash.
- A hash whose password fails the current policy is never upgraded, because the rehash applies the policy.

## Checklist for host applications

- [ ] After upgrading, turn lockout on for existing users, and always pass `lockout_on_failure: true`.
- [ ] Build sessions from the user that `authenticate` returns, and check them with `validate_security_stamp` on each request.
- [ ] With two-factor, call `access_failed` for a wrong code and `reset_access_failed_count` after a right one.
- [ ] Rate-limit sign-in and registration by IP address and overall, and limit concurrent sign-ins.
- [ ] Do not expose `reset_password` or `confirm_*` without your own verified token.
- [ ] Never serialize or log `UserAccount` or `UserToken`, and never deserialize one from a request.
- [ ] Treat `RequiresTwoFactor` as not signed in.
- [ ] Give imported users a security stamp with `update_security_stamp`. Without one they can sign in, but `validate_security_stamp` rejects every session.
- [ ] Limit attempts at `change_password`, which does not count wrong passwords.
- [ ] On `ConcurrencyFailure` or a store error, load the user again and repeat the change. Do not save users through `UserAccountManager` or a store: those writes are unconditional.
- [ ] Send reset and confirmation mail only to the stored address, never the one typed in.
- [ ] Check that a claim or login belongs to the user before removing it.
- [ ] Do not copy the README's `Bearer <username>` example.
