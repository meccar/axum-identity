# Security model

Audited at commit `6e110b8` and updated with each fix since. "Tested" findings were reproduced by running the crate; "by reading" ones were not.

**The crate is not ready for production.** No finding in the table below is open, but some have remainders, and the release gates in the [release readiness audit](release-readiness-audit.md) are incomplete. Passing tests do not change that. The remaining work is in [implementation-roadmap.md](implementation-roadmap.md).

## Scope

The crate stores credentials, decides whether a sign-in succeeds, and issues and checks sessions. The host application does the rest.

| Topic | The crate does by itself | The host has to |
| --- | --- | --- |
| Passwords | Hashes them and applies the policy. Does not know which ones are common | Use TLS, limit the request size, keep passwords out of logs |
| Guessing | Locks a new user after 5 failures, if you pass `lockout_on_failure: true` | Limit requests by IP address and account: sign-in, registration, reset. `web::limit` and `ActionLimits` do it once you put them there |
| Sessions | Random tokens, stored as hashes. Ends them on expiry, sign-out, a password, user name, email, phone or two-factor change, an administrator's lockout, or deletion | Call `create_session` only after a verified sign-in, and call `revoke_session` at sign-out |
| Password reset | Tokens that work once, for one user, for 1 hour | Send them only to the stored address, and answer alike for unknown users |
| Email and phone confirmation | Tokens that work once, for one user and address, for 24 hours or 15 minutes | Send them only to the stored address, limit how often, and decide what an unconfirmed user may do |
| Finding out who has an account | Answers alike for unknown users, wrong passwords and locked accounts | Never show or act visibly on `SignInAttempt::failure`. Registration still reveals taken names |
| Load | Limits how many passwords are hashed at once | Create one manager and clone it. Set request timeouts |
| Two-factor | Refuses every session until a code from the authenticator or a recovery code is accepted. Limits guesses, accepts each code once, encrypts the secrets | Keep the key apart from the database, and back it up. Show secrets and recovery codes once, tell the user about a pause, and check who is asking before a reset |
| Routes | Answers 401 or 403 where you put `AuthenticatedUser` or `authorize` | Put them there. **A route without either is public** |
| Records | Nothing | Check that a record belongs to the user |
| Manager methods | No authorization at all: whoever can call `set_password` can change a password | Guard every call |
| Imported or trusted addresses | `confirm_*_without_proof` sets the flag on your word | Call them only for administrators and imports |
| Secrets in output | `UserAccount` and `UserToken` cannot be serialized, and `Debug` hides their secrets | Return `UserProfile`, and do not log request bodies |
| Browsers | With `SessionTransport::Cookie`: a cookie that scripts cannot read, and 403 for requests from other sites | Put every route that uses the session **and the sign-in** inside `authenticate_with`. State the right origin. Change nothing in a `GET`. Prevent script injection |
| Old rows | Refuses expired tokens | Call `delete_expired_tokens` now and then |

## Assets

| Asset | Storage | Exposure to watch |
| --- | --- | --- |
| Password | Never stored | Request logs in the host |
| `password_hash` | Argon2id PHC string | Code that reads the public field and prints it |
| `security_stamp` | Plain text | The same. It no longer grants anything by itself, but hosts with sessions of their own compare it |
| Reset and confirmation tokens | SHA-256 hash | The mail that carries it, and logs of the URL it is in |
| Session token | SHA-256 hash | Request logs and browser storage |
| Two-factor challenge | SHA-256 hash | The same. It is no session: it needs a code, and lasts 5 minutes |
| Authenticator secret | XChaCha20-Poly1305 with `SecretKeys`, tied to its user | The key, if it is kept next to the database or its backup |
| Recovery codes | SHA-256 hash of 128 random bits | The page that shows them, once |
| `user_tokens.value` | Plain text, as given | Database readers. Encrypt it, or hash it if it is only compared |

## Protections in place

- Argon2id with 19 MiB, 2 iterations, parallelism 1 and a random 16-byte salt. The settings are stored in each hash. A hash below the configured ones is replaced at sign-in, one that takes more work is not. Settings below a minimum are refused.
- Legacy bcrypt hashes verify and are upgraded at sign-in.
- All values are bound parameters. Column names from callers are checked against the entity's columns, then quoted.
- Page size is capped at 1000.
- HTTP errors do not include store, SQL or hashing detail.
- A changed password, user name, email address, phone number or two-factor setting, and an administrator's lockout, rotate the security stamp. That ends sessions and pending tokens for good. `IdentityManager::update` cannot be used to get around this.
- Reset, confirmation and session tokens carry 256 random bits. A database reader finds only their hashes, which cannot be used as tokens.
- The Axum layer fails closed: a missing layer, an unreadable header or a database error never counts as signed in.
- A user is saved only if it has not changed since it was loaded, and a sign-in is accepted only if the user has not changed since the password was checked.
- Failed sign-ins are counted in one SQL statement, so parallel guesses all count.
- An unknown user, a wrong password and a locked account get the same answer after one hash and the same statements.
- Passwords are hashed away from the async threads, a limited number at a time.
- An administrator's lockout is stored apart from automatic ones and always applies.
- A browser gets the session in a `__Host-` cookie with `HttpOnly`, `Secure` and `SameSite`. Unsafe requests, also to sign in, have to come from the application's own origin or a listed one. See [Browser sessions](#browser-sessions).
- Changing the email address inside a session needs a proof of identity that is at most 5 minutes old, and with two-factor on a second factor.
- Every refusal by a rate limit is made before looking for the user, so it tells nothing about who exists.
- `unsafe` code is forbidden. CI runs `cargo audit`.

## Two-factor sign-in

| Attack | What stops it |
| --- | --- |
| Going around the second step | Nothing else issues a session while the flag is on. A host cannot claim a second factor, and `create` and `update` cannot change the flag |
| Guessing a code | Five for each challenge. Five wrong ones in a row start a pause of 15 minutes, and 100, in a row or in 30 days, disable the authenticator. Counted before the check, so parallel guesses all count, wherever a code is accepted. With these limits, someone who knows the password has a chance of about 0.2% in a year ([calculation](mfa-design.md#why-lockout-is-not-enough)) |
| Using a code again | The step it belongs to is stored in the statement that accepts it. Older ones are refused |
| A stolen session turns two-factor off or changes the device | A proof with password (and code, if two-factor is on) at most 5 minutes old, **and** a code in the call. None of these calls renews the proof, so codes alone never keep a session fresh |
| Reading the database | Secrets are encrypted, codes and challenges hashed. A value copied to another user does not decrypt |

**Not covered.** A page that imitates yours and passes password and code on at once: only passkeys prevent that. Someone who knows the password can disable the authenticator by guessing; the owner then needs a recovery code. Whoever has the database **and** the key can compute codes.

## Browser sessions

| Attack | What stops it |
| --- | --- |
| A foreign or sibling site sends a request with the user's cookie | `Sec-Fetch-Site`, or `Origin` for older browsers. Without either: 403. `SameSite` is a second layer, which does not cover siblings |
| It signs the user in to the attacker's account | The same check, because it covers requests without a session too |
| A cookie is planted before the sign-in | The sign-in always makes a new token. The `__Host-` prefix keeps siblings from setting one, and two cookies of that name count as none |
| A script reads the cookie | `HttpOnly`. The script can still act as the user while the page is open |
| A stolen session changes the address, to reset the password later | `change_email` needs a fresh proof |

**Not covered.** A `GET` that changes something. A trusted origin that is itself taken over. `allow_clients_without_origin` lets requests without a session through if they do not say where they come from; they get no session cookie.

`insecure_for_local_development` drops `Secure` and the prefix. `CookieSessions::with_cookie` refuses it unless the origin is on this computer.

Answers to a user whom a cookie has signed in get `Cache-Control: no-store`, unless the route sets something else.

## Rate limits

They reduce load and guessing across many accounts. **No credential relies on them**: they are lost at a restart, and each instance counts for itself. The lockout, which is in the database, protects one account.

- `X-Forwarded-For` counts only from listed proxies, read from the right. List a network only if nobody else can connect from it. **Each listed proxy has to add the address it was called from, or replace the header.** One that passes it on unchanged lets every client choose its address. If you forget to list your proxy, all users share its limit.
- Whoever knows a name can use up the limit of that account from several addresses, 50 attempts an hour by default. That keeps its owner from signing in, as the lockout does.
- Whoever is signed in can learn with `change_email` whether an address is registered, as anyone can by registering. Limit it by user ID with `LimitedAction::EmailChange`.
- A flood of keys with the same quota can make the in-memory limiter forget keys that were used only a little.
- The address limit counts an IPv6 customer by the /64 network. Someone with a larger one has as many allowances as it has /64 networks.

## Findings

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| SEC-1 | Fixed for new users | Lockout was off by default. [Existing users need one statement](upgrading.md#steps) | Tested |
| SEC-2 | Fixed (was critical) | Reset token was the security stamp | Tested |
| SEC-3 | Fixed (was high) | Sign-in result and timing revealed which users exist. [Small differences remain](#sec-3-sign-in-revealed-which-users-exist-fixed) | Tested |
| SEC-4 | Fixed (was high) | `UserAccount` serialized its secrets | Tested |
| SEC-5 | Fixed (was critical) | A concurrent sign-in undid a password change, or was accepted with the old password | Tested |
| SEC-6 | Fixed (was medium) | Lockout expiry and format problems | Tested |
| SEC-7 | Fixed (was medium) | Addresses were confirmed without proof | Tested |
| SEC-8 | Fixed (was medium) | Password policy gaps | Tested |
| SEC-9 | Fixed (was medium) | Hashing blocked the async runtime | Tested |
| SEC-10 | Fixed (was low) | `BcryptPasswordHasher` always asked for a rehash | Tested |
| SEC-11 | Fixed (was high) | Parallel guesses bypassed lockout | Tested |
| SEC-12 | Fixed (was medium). [Existing users need one call](upgrading.md#names-and-email-addresses) | Unicode look-alike email found another account | Tested |
| SEC-13 | Fixed (was medium) | `Deserialize` let a caller set protected fields | Tested |
| SEC-14 | Fixed (was high) | An administrator's lockout could be ignored and erased | Tested |
| SEC-15 | Fixed (was medium) | Email validation accepted line breaks and spaces | Tested |
| SEC-16 | Fixed (was high) | README quick start had no real authentication | Tested |
| SEC-17 | Fixed (was low) | Claims and logins were removed without an owner check | Tested |
| SEC-18 | Fixed (was low) | Weak or ignored hashing settings | Tested |

External logins match exactly on every database, and an identity that is linked cannot be linked again. `Repository::update` and `bulk_upsert` on `UserLogin` can still move it to another user, so use `add_login`.

IDs match exactly on every database too ([DB-17](database-design.md#db-17-mysql-ignored-case-and-accents-in-ids-fixed-was-low)).

### Ways to start a session

`SignInManager::authenticate` with `create_session`, and `TwoFactorManager::complete_sign_in`, are the only two that should be used. Everything else that is public and could end in a session trusts its caller:

| Item | What it does not check |
| --- | --- |
| `create_session`, `create_session_with` | That the user has just proved who they are. They do check two-factor, confirmation and lockout |
| `start_challenge` | The same. After it, a code alone is enough |
| `SessionStore::issue_session` and the other store methods | Password, second factor, confirmation and lockout. They check only that the user exists and has the given stamp |
| `UserAccountManager::update`, the writes of `Repository` | Anything. They can turn two-factor off or replace a password hash |
| `disable_two_factor_without_proof`, `set_password`, `add_password` | Who is asking |

### Rows that wait for cleanup

Expired rows in `security_tokens` stay until `delete_expired_tokens`, and nothing limits how many one user has. Each needs a sign-in, or a request for a reset or confirmation, so limit those.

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
- **Hashes with other settings take a different time**, because checking uses the settings in the hash. In one measurement on a busy machine an unknown user took 50 ms, a bcrypt hash of cost 12 took 649 ms, and Argon2 with 4 MiB and 1 iteration 12 ms. After an import, or a change of settings, one attempt shows that such a user exists. It ends for each user with the next successful sign-in, which upgrades the hash. It does not end for a hash that is stronger than the configured settings: such a hash is kept, because a weaker one would only hide the user better. For accounts that nobody uses, remove the password and let the owner reset it.
- With `lockout_on_failure: false`, a wrong password takes no statement after the hash, so a right one that is overtaken by a lockout still takes longer.
- Registration still tells whether a name or address is taken: see [below](#registration). So does anything the host adds, such as a different message or a mail sent before answering.
- `check_password_async`, `sign_in`, `create_session` and `change_password` do report a lockout. They are for callers who have already proved who the user is.

#### Registration

`create` returns `DuplicateUserName` or `DuplicateEmail`, and has to: the user must be able to choose another name. It used to look for duplicates before it checked the password. Names could then be probed with a password that is refused, so without creating an account, and a taken name was answered faster than a free one. Now everything about the input is checked first, then the password is hashed, and only then the database is asked. A taken name costs the same hash as a free one. The free one also costs an `INSERT`, which is the smaller part.

User names are public in most applications. If yours must not tell which **email addresses** are registered:

1. Do not return `DuplicateEmail`. Answer "check your mail" either way, in the same time: do the work in the background.
2. Send a confirmation link to a new address, and a note such as "you already have an account" to a known one.
3. Take no user name, or make one up, because `DuplicateUserName` tells the same if people use their address as a name.

`set_email` and `set_user_name` report duplicates as well, but only to someone who is signed in. Limit registrations by IP address in any case.

#### A hasher that refuses a password

`BcryptPasswordHasher` refuses new passwords of more than 72 bytes. For an unknown user, sign-in hashes the given password, so without care only unknown users would have got that error. A stand-in is hashed instead. A custom hasher has to refuse such passwords in `check_input`, not only in `hash_password`.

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

**Not covered.** The fields are public, so code that prints `user.password_hash` still can. **Errors of the database can contain values of the row:** on MySQL already the `Display` form (`Duplicate entry '…'`), on PostgreSQL the `Debug` form. Log `code()` and `kind()` of `sqlx::Error::Database` instead of the text.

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
- A correct password cleared the count before two-factor was complete. It no longer does; accepting the code does it.

### SEC-7: Addresses were confirmed without proof (fixed)

**Cause.** `confirm_email` and `confirm_phone_number` only set a flag, and the crate had nothing to check a proof with. Three more ways led to the same result: `update` and `create` accepted `email_confirmed: true` from the caller, a changed phone number stayed confirmed, and both methods confirmed users who had no address at all.

**Fix.** `generate_email_confirmation_token` and `generate_phone_confirmation_token` return 256 random bits, stored as a hash in `security_tokens` like [reset tokens](#sec-2-reset-token-was-the-security-stamp-fixed). `confirm_email` and `confirm_phone_number` now take the token.

| A token is refused if | Because |
| --- | --- |
| It was sent for another address, user or purpose | The purpose and the address are part of the hash. User and purpose are compared as well |
| The password, user name, address, phone number or two-factor setting changed since | The security stamp is another |
| An administrator has locked the user | Checked in the same statement as the write |
| It is older than `email_confirmation_lifetime_secs` (24 hours) or `phone_confirmation_lifetime_secs` (15 minutes) | `expires_at` |
| It, or another one for the same address, was used | Using one deletes all of them |

**Why it works only once.** One transaction updates the user, on the condition that address and stamp are unchanged, and then deletes the token. If it deleted none, the update is undone. The user row comes first, so parallel requests wait for each other on every database, and the second finds no token.

**Other ways are closed.** `update` and `create` refuse a flag that nobody has proved with `NotAllowed`. A new address or number is always unconfirmed. For an administrator, an import, or an identity provider that has verified the address, there are `confirm_email_without_proof` and `confirm_phone_number_without_proof`: the name is a warning for whoever reviews the code. The stores, and `UserAccountManager`, still write what they are given.

A changed user name or phone number now also rotates the security stamp.

**Behaviour to know.** Asking for another token does not cancel earlier ones, because anyone may be able to ask. Confirming signs nobody out. `set_email` changes the address at once and leaves it unconfirmed; there is no "change it only after confirmation" yet ([R-20](implementation-roadmap.md#r-20-confirmation-tokens-main-part-done)).

**Not covered.** Phone tokens are meant for a link. Do not cut them down to a code of six digits: nothing counts wrong guesses. Someone can register with an address that is not theirs, and the owner may then confirm it by clicking. Let nobody act on an unconfirmed address, and never link accounts by one.

### SEC-8: Password policy gaps (fixed)

**Cause.** The rules existed twice, in `IdentityManager` and in a `PasswordValidator` that nothing used, and they differed. `required_unique_chars` was ignored, length was counted in bytes, and there was no maximum. bcrypt cut passwords off after 72 bytes without a word, and took `a` and `a\0a` for the same password.

**Fix.** One set of rules for registration and for changed, set, added and reset passwords. A test sends each kind of bad password through every one of these ways.

| Option | Was | Now | Why |
| --- | --- | --- | --- |
| `required_length` | 8 bytes | 15 characters | NIST SP 800-63B-4 asks for this where the password is the only factor |
| `max_length` | None | 128 characters | Leaves room for passphrases, and stops megabytes from being hashed |
| `require_digit`, `_lowercase`, `_uppercase`, `_non_alphanumeric` | On | Off | People meet them in guessable ways (`Password1!`). NIST tells not to demand them. Turn them on if a contract asks for it |
| `required_unique_chars` | Ignored | 5 | Only against `aaaaaaaaaaaaaaa` |

Characters are Unicode code points, and case works for every script. [How to keep the old rules](upgrading.md#new-rules-for-passwords).

- **Signing in never applies the policy**, so existing passwords keep working.
- **Common and leaked passwords are not blocked by themselves.** Add a check with `with_password_validator`. It comes on top of the options and cannot replace them. It is synchronous, so read a list into memory. To ask a service, do it in the handler, before the call.
- **What the hasher cannot take** is refused with a reason: see `PasswordHasher::check_input`.
- **No history of old passwords.** It makes people count upwards, and would mean storing more hashes.
- **Passwords are not normalized.** `é` typed as one character or as two gives two passwords. Changing that would lock out users whose hash was made without it. Normalize to NFC in the host, everywhere, if your application is new and this matters to you.

### SEC-9: Hashing blocked the async runtime (fixed)

**Cause.** `PasswordHasher` is synchronous, and every manager method called it directly on the async worker thread. A few simultaneous sign-ins stopped every other task, also requests that have nothing to do with passwords.

**Fix.** `create`, `authenticate` (check, pretended check and hash upgrade), `change_password`, `set_password`, `add_password` and `reset_password` hash in `tokio::task::spawn_blocking`.

- At most `IdentityOptions::hashing.max_concurrent` run at once: by default as many as there are cores. The others wait in order, without a thread or a database connection.
- A request that is dropped while waiting leaves the queue. A hash that has started cannot be stopped, so it keeps its place until it ends: hanging up does not get around the limit.
- Hashers, stored hashes and errors are unchanged. A panic in a hasher still reaches the caller.

With 4 workers on 8 cores, 256 simultaneous sign-ins made a 1 ms timer up to 194 ms late before, and up to 21 ms late now, in about the same total time. With other programs keeping the machine busy it was 436 ms and 60 ms.

**What is left.**

- The synchronous `verify_password`, `hash_password` and `check_password` of the trait `TIdentityManager` are gone. The `_async` methods of `IdentityManager` replace them.
- `PasswordHasher` and `PasswordValidator` are synchronous on purpose. The managers run the hasher on blocking threads. The validator runs where it is called, so it must not wait for anything.
- The limit belongs to a manager and its clones. A host that builds a manager for each request has no limit.
- At most `hashing.max_waiting` requests wait, 256 by default. The next gets `IdentityError::Busy` at once: the same for known and unknown users, before the database is asked, and nothing is counted. Sign-in, registration, password change and reset share the queue, so **someone who sends more sign-ins than the machine can hash still keeps others from signing in**, but not from anything else. Limit requests by IP address, for example with [`limit_address`](rate-limiting-design.md).

### SEC-10: `BcryptPasswordHasher` always asked for a rehash (fixed)

**Cause.** Every correct password returned `SuccessRehashNeeded`, whatever the hash, so with bcrypt as the main hasher every sign-in computed and wrote a new one.

**Fix.** Both hashers now tell apart:

| Stored hash | `BcryptPasswordHasher` | `Argon2PasswordHasher` |
| --- | --- | --- |
| As configured, or takes more work | `Success` | `Success` |
| Below the configured cost, or memory, or memory times iterations, or length of salt or hash | `SuccessRehashNeeded` | `SuccessRehashNeeded` |
| Outdated algorithm | An error | bcrypt and Argon2 version 16: `SuccessRehashNeeded` |
| bcrypt, and the password has more than 72 bytes or a zero byte | `Success` | `Success`: bcrypt has not seen all of it, so a typing error could become the new password |

A rehash used to follow any *difference* in the Argon2 settings, so a lower setting weakened stronger hashes one sign-in at a time.

The new hash is written only if the old one and the security stamp are still there, so it cannot replace a password that was changed meanwhile. What can happen is that saving the user at the same moment brings the old hash of the same password back. The next sign-in replaces it again.

### SEC-11: Parallel guesses bypassed lockout (fixed)

**Cause.** The count was read, increased in memory and written back, so parallel failures overwrote each other. All of 200 parallel wrong guesses were answered as ordinary failures, and the account stayed open.

**Fix.** One SQL statement counts and locks. A correct guess is accepted only if the user is not locked at that moment, so guesses already in progress when the limit is reached are refused, right or wrong. They still cost a password hash each: limit concurrent sign-ins in the host.

### SEC-12: Unicode look-alike email found another account (fixed)

**Cause.** `to_uppercase` maps dotless `ı` to `I`, so looking up `mıke@x.com` returned `mike@x.com`. A host that sends a reset link to the address as typed sent it to the attacker.

**Fix.** User names, addresses and role names share one rule, by which no character outside ASCII ever becomes an ASCII one. A test tries every assigned character. It also covers the Kelvin sign `K`, which the Unicode normal form turns into a `K`, and which the rule for role names had missed. A stored row is found only if its own name or address gives the value searched for, so [data that has not been upgraded](upgrading.md#names-and-email-addresses) cannot lead to the wrong user.

Letters that only look alike, such as a Cyrillic `а`, are different characters and belong to different users. The crate does not warn about them.

### SEC-13: `Deserialize` let a caller set protected fields (fixed)

A handler taking `Json<UserAccount>` kept the caller's ID, `email_confirmed: true`, and a failure count of -2147483648 that defeats lockout. `UserAccount` is no longer `Deserialize`, so such a handler does not compile. `create` still keeps most of what the host sets in the struct, so that users can be imported, but refuses confirmed addresses (SEC-7).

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

### SEC-18: Weak or ignored hashing settings (fixed)

**Cause.** `Argon2Options` accepted whatever the library could compute, such as 8 KiB and 1 iteration. `salt_len` did nothing, and `hash_len` was not compared with stored hashes. If the default hasher could not be made, a different one was used without notice.

**Fix.** `Argon2PasswordHasher::new` and `BcryptPasswordHasher::new` return an error that names the setting and its limits. Nothing is corrected silently.

| Setting | Least | Most | Default |
| --- | --- | --- | --- |
| `memory_kib` | 7,168 | 1,048,576 (1 GiB) | 19,456 |
| `iterations` | 1 | 64 | 2 |
| `memory_kib` times `iterations` | 35,840 | 4,194,304 | 38,912 |
| `parallelism` | 1 | 16 | 1 |
| `salt_len` | 16 | 48 | 16 |
| `hash_len` | 16 | 64 | 32 |
| bcrypt cost | 10 | 16 | 12 |

The lower limits let through each combination that the OWASP Password Storage Cheat Sheet recommends. The upper ones stop a typing error from taking the server down. They do not say that a value suits your machine: **`memory_kib` times `hashing.max_concurrent` has to fit into memory.** Measure on your server, and choose the highest settings with which a hash stays well under a second.

Stored hashes are checked with the settings they contain, also with weaker ones, and replaced at the next sign-in. A custom `PasswordHasher` is not checked.

## Checklist for host applications

- [ ] After upgrading, turn lockout on for existing users, and always pass `lockout_on_failure: true`.
- [ ] Call `create_session` or `create_session_with` only with the user that `authenticate` returned. They do not check a password. Name only methods that the user has just passed.
- [ ] Put `AuthenticatedUser` or `authorize` on every route that is not public, and test that each answers 401 without a token.
- [ ] Pass `start_challenge` the user that `authenticate` returned, never one found by a name or ID from the client: a code alone would then be enough to sign in. In browsers, keep the challenge in a cookie of its own.
- [ ] Never accept `UserRole` or `UserClaim` from a request: they can still be deserialized, and storing one grants a privilege.
- [ ] Log `TwoFactorAttempt::failure`, but answer every refusal alike. Write to the user when it is `Paused` or `AuthenticatorDisabled`, and when a recovery code was used: someone else may know the password.
- [ ] Call `disable_two_factor_without_proof` only for an administrator who has checked who is asking. Never offer it by mail.
- [ ] If you keep sessions of your own instead, store the `security_stamp` of the user that `authenticate` returned, and call `validate_security_stamp` on each request.
- [ ] Rate-limit sign-in and registration by IP address and account, before calling `authenticate`, and set a request timeout: sign-ins wait for a free place to hash. List your proxies in `TrustedProxies`.
- [ ] For browsers, put all routes with `authenticate_with` in one place, and test that a `POST` with a foreign `Origin` gets 403, also at the sign-in.
- [ ] At sign-in, revoke the session that the browser brought along. At sign-out, end the session first and then remove the cookie.
- [ ] Before something sensitive that has no method of its own, use `find_recently_authenticated_user`.
- [ ] Show one message for every refused sign-in. Log `SignInAttempt::failure`, but never return it.
- [ ] Create one `SignInManager` when the application starts, and clone it. Each new one has a hashing limit of its own.
- [ ] After restoring a backup, delete all rows of `security_tokens` before the application starts: [why](upgrading.md#restoring-a-backup).
- [ ] Never call methods of a store or of `UserAccountManager` from a handler: see [Ways to start a session](#ways-to-start-a-session).
- [ ] Never call `confirm_email_without_proof` or `confirm_phone_number_without_proof` because of a request from the user.
- [ ] Confirm on a `POST`, not when the link is opened: mail scanners open links. Put the user's ID in the link, not the address.
- [ ] Block common and leaked passwords with `with_password_validator`.
- [ ] Answer a reset request alike, and equally fast, for known and unknown addresses, and limit how many mails one address gets.
- [ ] Put a reset token in the fragment of a link (`#token=…`), or keep the page's URL out of logs and `Referer` headers.
- [ ] Never print `password_hash`, `security_stamp` or a token, and log only `code()` and `kind()` of database errors: on MySQL their text contains values of the row.
- [ ] Treat `RequiresTwoFactor` as not signed in.
- [ ] Give imported users a security stamp with `update_security_stamp`. Without one they can sign in, but cannot get a session or a reset token.
- [ ] For a signed-in user, call `SignInManager::change_password`. The method of `IdentityManager` does not count wrong passwords.
- [ ] When it answers `ProofRequired`, ask with `confirm_password`. `Policy::authenticated_within` does the same for a whole route.
- [ ] On `ConcurrencyFailure` or a store error, load the user again and repeat the change. Do not save users through `UserAccountManager` or a store: those writes are unconditional.
- [ ] Put the user's ID in a reset link as well. Looking the user up by address when the link is used takes longer for one that exists.
- [ ] Send reset and confirmation mail only to the stored address, never the one typed in.
- [ ] After `change_email`, tell the old address.
- [ ] When you remove a claim or login, pass the ID of the signed-in user, not one from the request.
- [ ] Call `delete_expired_tokens` regularly. On MySQL, ending all sessions of a user (`revoke_sessions`) at the moment when one of them is used or ended can make either request fail with a deadlock error, `revoke_session_by_id` included. Nothing is half done: try again.
