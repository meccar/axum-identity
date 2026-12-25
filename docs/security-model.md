# Security model

Audited at commit `6e110b8` and updated with each fix since. "Tested" findings were reproduced by running the crate; "by reading" ones were not.

**The crate is not ready for production.** No critical finding is open, but a high one is: SEC-3 (sign-in timing). Passing tests do not change that. The remaining work is in [implementation-roadmap.md](implementation-roadmap.md).

## Scope

The crate stores credentials, decides whether a sign-in succeeds, and issues and checks sessions. The host application does the rest.

| Topic | The crate does by itself | The host has to |
| --- | --- | --- |
| Passwords | Hashes them and applies the policy | Use TLS, limit the request size, keep passwords out of logs |
| Guessing | Locks a new user after 5 failures, if you pass `lockout_on_failure: true` | Limit requests by IP address and overall: sign-in, registration, reset |
| Sessions | Random tokens, stored as hashes. Ends them on expiry, sign-out, a password, email or two-factor change, an administrator's lockout, or deletion | Call `create_session` only after a verified sign-in, and call `revoke_session` at sign-out |
| Password reset | Tokens that work once, for one user, for 1 hour | Send them only to the stored address, and answer alike for unknown users |
| Two-factor | Refuses `create_session` while it is on | Verify the second factor, then call `create_session_after_two_factor` |
| Routes | Answers 401 or 403 where you put `AuthenticatedUser` or `authorize` | Put them there. **A route without either is public** |
| Records | Nothing | Check that a record belongs to the user |
| Manager methods | No authorization at all: whoever can call `set_password` can change a password | Guard every call |
| Email and phone | Stores the confirmed flags | Prove ownership before calling `confirm_*` |
| Secrets in output | `UserAccount` and `UserToken` cannot be serialized, and `Debug` hides their secrets | Return `UserProfile`, and do not log request bodies |
| Browsers | Nothing: tokens go in the `Authorization` header | Store the token safely. If you put it in a cookie, add CSRF protection |
| Old rows | Refuses expired tokens | Call `delete_expired_tokens` now and then |

## Assets

| Asset | Storage | Exposure to watch |
| --- | --- | --- |
| Password | Never stored | Request logs in the host |
| `password_hash` | Argon2id PHC string | Code that reads the public field and prints it |
| `security_stamp` | Plain text | The same. It no longer grants anything by itself, but hosts with sessions of their own compare it |
| Reset token | SHA-256 hash | The mail that carries it, and logs of the URL it is in |
| Session token | SHA-256 hash | Request logs and browser storage |
| `user_tokens.value` | Plain text, as given | Database readers. Encrypt it, or hash it if it is only compared |

## Protections in place

- Argon2id with 19 MiB, 2 iterations, parallelism 1 and a random 16-byte salt. Memory, iteration and parallelism settings are stored per hash, and a change triggers a rehash at sign-in (exceptions in SEC-18).
- Legacy bcrypt hashes verify and are upgraded at sign-in.
- All values are bound parameters. Column names from callers are checked against the entity's columns, then quoted.
- Page size is capped at 1000.
- HTTP errors do not include store, SQL or hashing detail.
- A changed password, email address or two-factor setting, and an administrator's lockout, rotate the security stamp. That ends sessions and pending resets for good. `IdentityManager::update` cannot be used to get around this.
- Reset and session tokens carry 256 random bits. A database reader finds only their hashes, which cannot be used as tokens.
- The Axum layer fails closed: a missing layer, an unreadable header or a database error never counts as signed in.
- A user is saved only if it has not changed since it was loaded, and a sign-in is accepted only if the user has not changed since the password was checked.
- Failed sign-ins are counted in one SQL statement, so parallel guesses all count.
- An administrator's lockout is stored apart from automatic ones and always applies.
- `unsafe` code is forbidden. CI runs `cargo audit`.

## Findings

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| SEC-1 | Fixed for new users | Lockout was off by default. [Existing users need one statement](upgrading.md#steps) | Tested |
| SEC-2 | Fixed (was critical) | Reset token was the security stamp | Tested |
| SEC-3 | High | Sign-in timing reveals which users exist | Tested |
| SEC-4 | Fixed (was high) | `UserAccount` serialized its secrets | Tested |
| SEC-5 | Fixed (was critical) | A concurrent sign-in undid a password change, or was accepted with the old password | Tested |
| SEC-6 | Fixed (was medium) | Lockout expiry and format problems | Tested |
| SEC-7 | Medium | Confirmation and stamp gaps | Tested (stamps), by reading (confirmation) |
| SEC-8 | Medium | Password policy gaps | Tested (unique characters), by reading (rest) |
| SEC-9 | Medium | Hashing blocks the async runtime | Tested |
| SEC-10 | Low | `BcryptPasswordHasher` always asks for a rehash | Tested |
| SEC-11 | Fixed (was high) | Parallel guesses bypassed lockout | Tested |
| SEC-12 | Medium | Unicode look-alike email finds another account | Tested |
| SEC-13 | Fixed (was medium) | `Deserialize` let a caller set protected fields | Tested |
| SEC-14 | Fixed (was high) | An administrator's lockout could be ignored and erased | Tested |
| SEC-15 | Fixed (was medium) | Email validation accepted line breaks and spaces | Tested |
| SEC-16 | Fixed (was high) | README quick start had no real authentication | Tested |
| SEC-17 | Low | Claims and logins are removed without an owner check | By reading |
| SEC-18 | Low | Weak or ignored hashing settings | Tested |

External logins match exactly on every database, and an identity that is linked cannot be linked again. `Repository::update` and `bulk_upsert` on `UserLogin` can still move it to another user, so use `add_login`.

On MySQL, IDs ignore case and accents. Compare the ID of the row you loaded, not the one a request sent: see [DB-17](database-design.md#db-17-mysql-ignores-case-and-accents-in-ids-low-live).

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

### SEC-2: Reset token was the security stamp (fixed)

**Cause.** `reset_password` compared its token with the user's `security_stamp`, a value made for another purpose. It never expired, was stored in plain text, and appeared wherever a user was serialized or logged. Anyone who saw it could take over the account.

**Fix.** `generate_password_reset_token` returns 32 bytes from the operating system's random source, as 64 hex digits. The table `security_tokens` holds:

| Column | Purpose |
| --- | --- |
| `token_hash` | SHA-256 of the purpose and the token. A fast hash is enough, because 256 random bits cannot be guessed |
| `user_id`, `purpose` | Whom it is for, and what. The purpose is also part of the hash, so a changed row does not turn a session into a reset token |
| `security_stamp` | The stamp when it was issued. The token is valid only while the user still has it |
| `expires_at` | 1 hour later by default. The time comes from the application server, not the database |

Tokens are looked up by hash, so there is no comparison whose timing could reveal one.

**Why a token works only once.** The check and the password change are one `UPDATE` on the user, on the condition that a live token with the user's current stamp exists. The same statement renews the stamp, so every token of that user stops matching at that moment. Two requests with one token, or with two tokens of one user, cannot both succeed:

| Database | Second request at the same time |
| --- | --- |
| PostgreSQL | Waits for the first to commit, then evaluates the condition again on the new row |
| MySQL | Waits for the row lock, then reads the latest committed row, also under `REPEATABLE READ` |
| SQLite | Waits for the write lock, so it starts after the first has finished |

Alternatives considered:

| Option | Why not |
| --- | --- |
| Delete the token first, then change the password, in a transaction | More to go wrong: two tokens of one user can deadlock, and any other password change has to remember to delete tokens |
| Mark the token as used | The same, and it says nothing about password changes made elsewhere |
| Signed tokens without a table | Single use would still need the stamp, and the signing key is one more secret for the host to manage |
| `user_tokens` | No expiry, plain text |

**Behaviour to know.** A password that fails the policy, or a database error, leaves the token usable. Requesting another token does not cancel earlier ones, because anyone can request one. A reset does not lift an automatic lockout, and an administrator's lockout makes the token useless, also after it is lifted. If the password is changed again during a reset, the user object that `reset_password` leaves cannot start a session.

### SEC-3: Sign-in timing reveals which users exist

An unknown user name returns before any hashing. Averages over 5 attempts in a debug build: 0.06 ms for an unknown user, 297 ms for a wrong password, 531 ms for a correct one (it is verified twice). `LockedOut` and `NotAllowed` also confirm that an account exists, without a password.

**Fix:** verify against a fixed dummy hash when the user is missing, and reuse the first verification result.

### SEC-4: `UserAccount` serialized its secrets (fixed)

**Cause.** One type was both the database row and the obvious thing to return from a handler. It derived `Serialize`, `Deserialize` and `Debug` over the password hash and the security stamp. `UserToken` did the same with its value.

**Fix.** Skipping fields in `Serialize` would leave three other ways out or in, so each was closed:

| Path | Now |
| --- | --- |
| `Serialize` | Not implemented for `UserAccount` and `UserToken`: returning one from a handler does not compile |
| `Deserialize` | Not implemented either, which also fixes SEC-13 |
| `Debug`, also inside other types such as `SignInAttempt` | Shows `[redacted]` for the hash, the stamp and the token value |
| Reset and session tokens | `SecretToken` has no `Display` or `Serialize`, and its `Debug` is redacted. Reading it takes a call to `expose()` |
| Logs | The crate logs nothing. SQLx logs its statements, without the bound values. The middleware marks the `Authorization` header as sensitive |
| HTTP errors | Fixed messages without detail |

`UserProfile` is the public form. It holds personal data, so it is for the user themself, not for others.

**Not covered.** The fields are public, so code that prints `user.password_hash` still can. On PostgreSQL, the `Debug` form of an SQLx error can include values of the row; log errors with `Display`.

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

**What the host must do.** Pass the user that `authenticate` returned to `create_session`, which refuses it if the password has changed since. A host with sessions of its own stores that user's `security_stamp` and calls `validate_security_stamp` on each request.

### SEC-6: Lockout expiry and format problems (fixed)

- The count was kept when a lockout started, so the first wrong guess after it ended locked the user again. It now starts from zero.
- `set_lockout_end` accepted text that `is_locked_out` could not read. It now takes Unix seconds as `i64`.
- A correct password cleared the count before two-factor was complete. It no longer does; the host calls `reset_access_failed_count` after the second step.

### SEC-7: Confirmation and stamp gaps

- `confirm_email` and `confirm_phone_number` set the flag without a token.
- Changing the phone number or user name does not rotate the security stamp. Changing the email address or two-factor setting now does.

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

### SEC-13: `Deserialize` let a caller set protected fields (fixed)

A handler taking `Json<UserAccount>` kept the caller's ID, `email_confirmed: true`, and a failure count of -2147483648 that defeats lockout. `UserAccount` is no longer `Deserialize`, so such a handler does not compile. `create` itself still keeps what the host sets in the struct, so that users can be imported.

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
| `update`, also from a stale copy | No effect. A copy from before the lockout cannot be saved | No effect |
| Existing sessions | End, and stay ended when it is lifted | Continue |

`set_lockout_end` works whatever else changed, so a user who keeps saving a profile cannot dodge it. `update` never writes either column.

### SEC-15: Email validation accepted line breaks and spaces (fixed)

`"a@b.co\r\nBcc: v"` was valid, so a host that built mail headers from it could be made to add some. Whitespace and control characters are now rejected. Addresses stored earlier are not checked again.

### SEC-16: README quick start had no real authentication (fixed)

**Cause.** The crate had no sessions, so the example accepted `Authorization: Bearer alice` as alice. It did not compile either, so nobody noticed what it did.

**Fix.** The README and [`examples/axum_auth.rs`](../examples/axum_auth.rs) issue and check real session tokens. All Rust code in the README is compiled with the tests, and a test runs the example from registration to sign-out, including user names and IDs sent as tokens, which get 401.

### SEC-17: Claims and logins are removed without an owner check

`remove_claim` and `remove_login` take no user ID. A host that passes request IDs straight through lets one user delete another's.

### SEC-18: Weak or ignored hashing settings

- `Argon2Options` accepts very weak values such as 8 KiB and 1 iteration.
- `salt_len` is ignored. Changing `hash_len` does not trigger a rehash.
- A hash whose password fails the current policy is never upgraded, because the rehash applies the policy.

## Checklist for host applications

- [ ] After upgrading, turn lockout on for existing users, and always pass `lockout_on_failure: true`.
- [ ] Call `create_session` only with the user that `authenticate` returned. It does not check a password.
- [ ] Put `AuthenticatedUser` or `authorize` on every route that is not public, and test that each answers 401 without a token.
- [ ] Between the password and the second factor, keep the user ID and security stamp on the server, and load the user with `validate_security_stamp`. If the client sends the ID, a code alone is enough to sign in.
- [ ] Never accept `UserRole` or `UserClaim` from a request: they can still be deserialized, and storing one grants a privilege.
- [ ] With two-factor, call `access_failed` for a wrong code and `reset_access_failed_count` after a right one, and only then `create_session_after_two_factor`.
- [ ] If you keep sessions of your own instead, store the `security_stamp` of the user that `authenticate` returned, and call `validate_security_stamp` on each request.
- [ ] Rate-limit sign-in and registration by IP address and overall, and limit concurrent sign-ins.
- [ ] Do not expose `confirm_*` without your own verified token.
- [ ] Answer a reset request alike, and equally fast, for known and unknown addresses, and limit how many mails one address gets.
- [ ] Put a reset token in the fragment of a link (`#token=…`), or keep the page's URL out of logs and `Referer` headers.
- [ ] Never print `password_hash`, `security_stamp` or a token, and log database errors with `Display`, not `Debug`.
- [ ] Treat `RequiresTwoFactor` as not signed in.
- [ ] Give imported users a security stamp with `update_security_stamp`. Without one they can sign in, but cannot get a session or a reset token.
- [ ] Limit attempts at `change_password`, which does not count wrong passwords.
- [ ] On `ConcurrencyFailure` or a store error, load the user again and repeat the change. Do not save users through `UserAccountManager` or a store: those writes are unconditional.
- [ ] Send reset and confirmation mail only to the stored address, never the one typed in.
- [ ] Check that a claim or login belongs to the user before removing it.
- [ ] Call `delete_expired_tokens` regularly.
