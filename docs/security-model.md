# Security model

Audited at commit `6e110b8` and updated with each fix since. "Tested" findings were reproduced by running the crate; "by reading" ones were not.

**The crate is not ready for production.** No critical or high finding is open, but medium ones are, and features a real application needs are missing. Passing tests do not change that. The remaining work is in [implementation-roadmap.md](implementation-roadmap.md).

## Scope

The crate stores credentials, decides whether a sign-in succeeds, and issues and checks sessions. The host application does the rest.

| Topic | The crate does by itself | The host has to |
| --- | --- | --- |
| Passwords | Hashes them and applies the policy | Use TLS, limit the request size, keep passwords out of logs |
| Guessing | Locks a new user after 5 failures, if you pass `lockout_on_failure: true` | Limit requests by IP address and overall: sign-in, registration, reset |
| Sessions | Random tokens, stored as hashes. Ends them on expiry, sign-out, a password, email or two-factor change, an administrator's lockout, or deletion | Call `create_session` only after a verified sign-in, and call `revoke_session` at sign-out |
| Password reset | Tokens that work once, for one user, for 1 hour | Send them only to the stored address, and answer alike for unknown users |
| Finding out who has an account | Answers alike for unknown users, wrong passwords and locked accounts | Never show or act visibly on `SignInAttempt::failure`. Registration still reveals taken names |
| Load | Limits how many passwords are hashed at once | Create one manager and clone it. Set request timeouts |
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

- Argon2id with 19 MiB, 2 iterations, parallelism 1 and a random 16-byte salt. Memory, iteration and parallelism settings are stored per hash, and a change triggers a rehash at sign-in, except `hash_len` (SEC-18).
- Legacy bcrypt hashes verify and are upgraded at sign-in.
- All values are bound parameters. Column names from callers are checked against the entity's columns, then quoted.
- Page size is capped at 1000.
- HTTP errors do not include store, SQL or hashing detail.
- A changed password, email address or two-factor setting, and an administrator's lockout, rotate the security stamp. That ends sessions and pending resets for good. `IdentityManager::update` cannot be used to get around this.
- Reset and session tokens carry 256 random bits. A database reader finds only their hashes, which cannot be used as tokens.
- The Axum layer fails closed: a missing layer, an unreadable header or a database error never counts as signed in.
- A user is saved only if it has not changed since it was loaded, and a sign-in is accepted only if the user has not changed since the password was checked.
- Failed sign-ins are counted in one SQL statement, so parallel guesses all count.
- An unknown user, a wrong password and a locked account get the same answer after one hash and the same statements.
- Passwords are hashed away from the async threads, a limited number at a time.
- An administrator's lockout is stored apart from automatic ones and always applies.
- `unsafe` code is forbidden. CI runs `cargo audit`.

## Findings

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| SEC-1 | Fixed for new users | Lockout was off by default. [Existing users need one statement](upgrading.md#steps) | Tested |
| SEC-2 | Fixed (was critical) | Reset token was the security stamp | Tested |
| SEC-3 | Fixed (was high) | Sign-in result and timing revealed which users exist. [Small differences remain](#sec-3-sign-in-revealed-which-users-exist-fixed) | Tested |
| SEC-4 | Fixed (was high) | `UserAccount` serialized its secrets | Tested |
| SEC-5 | Fixed (was critical) | A concurrent sign-in undid a password change, or was accepted with the old password | Tested |
| SEC-6 | Fixed (was medium) | Lockout expiry and format problems | Tested |
| SEC-7 | Medium | Confirmation and stamp gaps | Tested (stamps), by reading (confirmation) |
| SEC-8 | Medium | Password policy gaps | Tested (unique characters), by reading (rest) |
| SEC-9 | Fixed (was medium) | Hashing blocked the async runtime | Tested |
| SEC-10 | Low | `BcryptPasswordHasher` always asks for a rehash | Tested |
| SEC-11 | Fixed (was high) | Parallel guesses bypassed lockout | Tested |
| SEC-12 | Fixed (was medium). [Existing users need one call](upgrading.md#names-and-email-addresses) | Unicode look-alike email found another account | Tested |
| SEC-13 | Fixed (was medium) | `Deserialize` let a caller set protected fields | Tested |
| SEC-14 | Fixed (was high) | An administrator's lockout could be ignored and erased | Tested |
| SEC-15 | Fixed (was medium) | Email validation accepted line breaks and spaces | Tested |
| SEC-16 | Fixed (was high) | README quick start had no real authentication | Tested |
| SEC-17 | Fixed (was low) | Claims and logins were removed without an owner check | Tested |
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
- Guessing cannot stop a signed-in user from changing the password: failures do not change `concurrency_stamp`, and `change_password` ignores an automatic lockout. Inside a session, five wrong passwords end that session and nothing else, so a stolen one cannot be used for guessing: see [below](#guessing-inside-a-session).
- An administrator can lift a lockout with `set_lockout_end(None)`.

#### Guessing inside a session

`SignInManager::change_password` and `confirm_password` take the session token. Each attempt is counted in the session before the password is checked, so parallel requests get no more than five checks between them. The count goes back to zero only together with a new token for the session. Requests that are given up still count. `IdentityManager::change_password` takes no session and counts nothing.

Whoever guesses in one session can start another only by signing in, where the lockout applies.

Alternatives considered:

| Option | Decision |
| --- | --- |
| Longer lockout, or one that grows each time | Not built in. It makes blocking a user cheaper than a fixed one, and 1,440 guesses a day is already little against a password that is not common or reused |
| Limit by IP address | Needed, in the host. The crate never sees the request. It stops one source from guessing across many accounts, which lockout does not, and from locking many users out. Read the address from a trusted proxy header only |
| Limit by account and IP together | Useful in the host, in front of lockout: a source that fails often is refused before it can lock the account |
| CAPTCHA, or a cookie for known devices | Host's choice. A known device can keep a separate allowance, so the user gets in while strangers are limited |

**Recommended:** keep the defaults, pass `lockout_on_failure: true`, limit sign-in attempts by IP address and overall, and block common passwords. If blocking a user would do more harm than guessing, raise `max_failed_attempts` before turning lockout off.

A lockout is not shown to the caller, because that would tell that the account exists: see [SEC-3](#sec-3-sign-in-revealed-which-users-exist-fixed).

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

### SEC-3: Sign-in revealed which users exist (fixed)

**Cause.** `authenticate` answered as soon as it knew the answer. Only an existing, unlocked and confirmed user with a password got as far as hashing, and `LockedOut` and `NotAllowed` were returned to anyone.

| Attempt | Before | Now |
| --- | --- | --- |
| Unknown user | `InvalidCredentials`, at once | `InvalidCredentials`, one hash |
| Wrong password | `InvalidCredentials`, one hash | the same |
| User without a password | `InvalidCredentials`, no hash | `InvalidCredentials`, one hash |
| Damaged stored hash | An error, or `InvalidCredentials` at once | `InvalidCredentials`, one hash, counted |
| Locked, wrong or right password | `LockedOut`, at once | `InvalidCredentials`, one hash |
| Confirmation missing, wrong password | `NotAllowed`, at once, never counted | `InvalidCredentials`, one hash, counted |
| Confirmation missing, right password | `NotAllowed`, at once | `NotAllowed`, one hash |
| Right password | `Success` or `RequiresTwoFactor` | the same |

**Fix.**

- Every attempt hashes once, also after a restart because the user changed meanwhile. For an unknown user, or one without a password, the given password is hashed and thrown away.
- An attempt that counts for nobody runs the same statements as a counted one, on an ID that does not exist. It changes no row, so a lockout is neither extended nor recorded. Every refusal takes three statements, also when the user is locked or deleted during the attempt.
- `SignInAttempt::failure` holds the real reason: `UnknownUser`, `WrongPassword`, `DamagedHash`, `LockedOut` or `NotAllowed`. **It is for logs and alerts. Never show it to the caller.**

**Why a locked account does not say so, even for the right password.** An answer that differs would confirm the password during the lockout, so guessing could go on. For the same reason `NotAllowed`, which does confirm a password, has to pass the lockout check in the same SQL statement as a successful sign-in.

**The cost.** A locked-out user is told that the password is wrong. Say in the message that the account may be locked for a while after several attempts, and tell the user by mail: `failure` is `LockedOut` on the attempt that starts the lockout. An attempt with an unknown name now costs as much as any other, so limits by IP address matter more.

Median times of 100 attempts each, with the default Argon2 settings, a release build, and the old and new code measured one after the other on the same laptop:

| | SQLite before | SQLite now | PostgreSQL before | PostgreSQL now | MySQL before | MySQL now |
| --- | --- | --- | --- | --- | --- | --- |
| Unknown user | 0.03 ms | 16.4 ms | 1.3 ms | 22.7 ms | 0.7 ms | 23.1 ms |
| Wrong password | 15.8 ms | 17.0 ms | 22.9 ms | 23.4 ms | 22.1 ms | 26.5 ms |
| No password | 0.5 ms | 16.5 ms | 4.7 ms | 22.9 ms | 3.6 ms | 26.7 ms |
| Locked | 0.04 ms | 16.4 ms | 1.3 ms | 22.8 ms | 0.7 ms | 23.6 ms |
| Right password | 15.7 ms | 16.5 ms | 20.8 ms | 21.2 ms | 20.9 ms | 23.6 ms |

**What is left.**

- A counted failure commits a changed row, which the others do not. That showed as about 0.6 ms on SQLite and PostgreSQL and 3 ms on MySQL. A patient attacker can average it out, but after 5 attempts the account is locked and looks like an unknown one. Limits by IP address close this.
- **Hashes with other settings take a different time**, because checking uses the settings in the hash. In one measurement on a busy machine an unknown user took 50 ms, a bcrypt hash of cost 12 took 649 ms, and Argon2 with 4 MiB and 1 iteration 12 ms. After an import, or a change of settings, one attempt shows that such a user exists. It ends for each user with the next successful sign-in, which upgrades the hash. For accounts that nobody uses, remove the password and let the owner reset it.
- With `lockout_on_failure: false`, a wrong password takes no statement after the hash, so a right one that is overtaken by a lockout still takes longer.
- Registration (`DuplicateUserName`, `DuplicateEmail`) still tells whether a name or address is taken. So does anything the host adds, such as a different message or a mail sent before answering.
- `check_password`, `sign_in`, `create_session` and `change_password` do report a lockout. They are for callers who have already proved who the user is.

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

### SEC-9: Hashing blocked the async runtime (fixed)

**Cause.** `PasswordHasher` is synchronous, and every manager method called it directly on the async worker thread. A few simultaneous sign-ins stopped every other task, also requests that have nothing to do with passwords.

**Fix.** `create`, `authenticate` (check, pretended check and hash upgrade), `change_password`, `set_password`, `add_password` and `reset_password` hash in `tokio::task::spawn_blocking`.

- At most `IdentityOptions::hashing.max_concurrent` run at once: by default as many as there are cores. The others wait in order, without a thread or a database connection.
- A request that is dropped while waiting leaves the queue. A hash that has started cannot be stopped, so it keeps its place until it ends: hanging up does not get around the limit.
- Hashers, stored hashes and errors are unchanged. A panic in a hasher still reaches the caller.

With 4 workers on 8 cores, 256 simultaneous sign-ins made a 1 ms timer up to 194 ms late before, and up to 21 ms late now, in about the same total time. With other programs keeping the machine busy it was 436 ms and 60 ms.

**What is left.**

- `verify_password`, `hash_password` and `check_password` of the trait `TIdentityManager` are synchronous, and stay so to keep the API. They block the calling thread and do not count towards the limit. In async code use `verify_password_async`, `hash_password_async` and `check_password_async` of `IdentityManager`.
- The limit belongs to a manager and its clones. A host that builds a manager for each request has no limit.
- At most `hashing.max_waiting` requests wait, 256 by default. The next gets `IdentityError::Busy` at once: the same for known and unknown users, and nothing is counted. Sign-in, registration, password change and reset share the queue, so **someone who sends more sign-ins than the machine can hash still keeps others from signing in**, but not from anything else. Limit requests by IP address. A limiter is [planned](rate-limiting-design.md).

### SEC-10: `BcryptPasswordHasher` always asks for a rehash

If it is configured as the main hasher, every successful sign-in writes a new bcrypt hash.

### SEC-11: Parallel guesses bypassed lockout (fixed)

**Cause.** The count was read, increased in memory and written back, so parallel failures overwrote each other. All of 200 parallel wrong guesses were answered as ordinary failures, and the account stayed open.

**Fix.** One SQL statement counts and locks. A correct guess is accepted only if the user is not locked at that moment, so guesses already in progress when the limit is reached are refused, right or wrong. They still cost a password hash each: limit concurrent sign-ins in the host.

### SEC-12: Unicode look-alike email found another account (fixed)

**Cause.** `to_uppercase` maps dotless `ı` to `I`, so looking up `mıke@x.com` returned `mike@x.com`. A host that sends a reset link to the address as typed sent it to the attacker.

**Fix.** User names, addresses and role names share one rule, by which no character outside ASCII ever becomes an ASCII one. A test tries every assigned character. It also covers the Kelvin sign `K`, which the Unicode normal form turns into a `K`, and which the rule for role names had missed. A stored row is found only if its own name or address gives the value searched for, so [data that has not been upgraded](upgrading.md#names-and-email-addresses) cannot lead to the wrong user.

Letters that only look alike, such as a Cyrillic `а`, are different characters and belong to different users. The crate does not warn about them.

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

### SEC-17: Claims and logins were removed without an owner check (fixed)

**Cause.** `remove_claim` and `remove_login` took no user ID, so a host that passed request IDs straight through let one user delete another's.

**Fix.** Both take the ID of the user, and the `DELETE` compares it. Pass the ID of the signed-in user, not one from the request.

### SEC-18: Weak or ignored hashing settings

- `Argon2Options` accepts very weak values such as 8 KiB and 1 iteration.
- `salt_len` is ignored. Changing `hash_len` does not trigger a rehash.
- Fixed: a hash whose password fails the current policy was never upgraded.

## Checklist for host applications

- [ ] After upgrading, turn lockout on for existing users, and always pass `lockout_on_failure: true`.
- [ ] Call `create_session` or `create_session_with` only with the user that `authenticate` returned. They do not check a password. Name only methods that the user has just passed.
- [ ] Put `AuthenticatedUser` or `authorize` on every route that is not public, and test that each answers 401 without a token.
- [ ] Between the password and the second factor, keep the user ID and security stamp on the server, and load the user with `validate_security_stamp`. If the client sends the ID, a code alone is enough to sign in.
- [ ] Never accept `UserRole` or `UserClaim` from a request: they can still be deserialized, and storing one grants a privilege.
- [ ] With two-factor, call `access_failed` for a wrong code and `reset_access_failed_count` after a right one, and only then `create_session_after_two_factor`.
- [ ] If you keep sessions of your own instead, store the `security_stamp` of the user that `authenticate` returned, and call `validate_security_stamp` on each request.
- [ ] Rate-limit sign-in and registration by IP address and overall, and set a request timeout: sign-ins wait for a free place to hash.
- [ ] Show one message for every refused sign-in. Log `SignInAttempt::failure`, but never return it.
- [ ] Create one `SignInManager` when the application starts, and clone it. Each new one has a hashing limit of its own.
- [ ] In async code, call `check_password_async`, not `check_password`, and the same for hashing and verifying.
- [ ] Do not expose `confirm_*` without your own verified token.
- [ ] Answer a reset request alike, and equally fast, for known and unknown addresses, and limit how many mails one address gets.
- [ ] Put a reset token in the fragment of a link (`#token=…`), or keep the page's URL out of logs and `Referer` headers.
- [ ] Never print `password_hash`, `security_stamp` or a token, and log database errors with `Display`, not `Debug`.
- [ ] Treat `RequiresTwoFactor` as not signed in.
- [ ] Give imported users a security stamp with `update_security_stamp`. Without one they can sign in, but cannot get a session or a reset token.
- [ ] For a signed-in user, call `SignInManager::change_password`. The method of `IdentityManager` does not count wrong passwords.
- [ ] Before something sensitive, compare `Principal::session().authenticated_at()` with the current time, and ask with `confirm_password` if it is old or unknown.
- [ ] On `ConcurrencyFailure` or a store error, load the user again and repeat the change. Do not save users through `UserAccountManager` or a store: those writes are unconditional.
- [ ] Send reset and confirmation mail only to the stored address, never the one typed in.
- [ ] When you remove a claim or login, pass the ID of the signed-in user, not one from the request.
- [ ] Call `delete_expired_tokens` regularly.
