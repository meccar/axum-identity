# Red-team report (P-02, phase 3)

27 December 2026. Attacked: the state in [BASELINE.md](BASELINE.md), code checksum `be3eaf04…2701f4f5`. **Nothing had been fixed when this was written, and this page is not changed afterwards.** What happens to each finding is in `REMEDIATION_LOG.md`.

## Result

| Critical | High | Medium | Low | Informational |
| --- | --- | --- | --- | --- |
| 0 | **1** | 4 | 15 | 11 |

- **RT-301 (High, MySQL only):** any user with an account can, by hanging up 20 to 30 times, leave database connections in an open transaction. Such a connection goes on accepting revoked sessions, loses writes that were reported as successful, or is missing from the pool while other users wait.
- **Four Medium findings:** a password check that vanishes (RT-101, RT-102), a password change without the second factor (RT-201), and an unproved address in a signed-in session (RT-202).
- No attack gave access without credentials, started a session of this crate without the second factor, or used a code or token twice.

**This does not show that the library is secure.** It shows what five passes on one machine found in a limited time.

## How it was done

| Pass | Surface | Report |
| --- | --- | --- |
| 1 | Authentication, passwords | [pass-1](passes/pass-1.md) |
| 2 | Sessions, second factor, browser | [pass-2](passes/pass-2.md) |
| 3 | Authorization, databases | [pass-3](passes/pass-3.md) |
| 3b | The same, because pass 3 had settled most hypotheses by reading only | [pass-3b](passes/pass-3b.md) |
| 4 | Exhaustion, Rust, supply chain | [pass-4](passes/pass-4.md) |

**IDs** are those of the passes, with these exceptions: RT-401 of pass 4 is RT-301 here. RT-411 to RT-415 are findings of pass 4 that had no ID there, and RT-310 to RT-314 are F-1 to F-5 of pass 3b.

Each pass worked alone, on a copy of its own, with SQLite, PostgreSQL 17.11 and MySQL 8.4.13. Passes 1, 2, 3 and 4 were run by general agents bound to `.claude/agents/red-team-attacker.md`, because that agent could not be loaded yet; pass 3b was run by the agent itself. The main session checked the High and Medium findings again, in the source or with attacks of its own, and gave the final severity.

The attackers were AI agents of the same kind as the one that wrote much of the code. **They may share its blind spots. A review by an outsider is still missing.**

The attack code is in a temporary folder outside the repository and will not last. What matters of it becomes regression tests.

## High

### RT-301: On MySQL, a client that hangs up leaves a connection in an open transaction

Found twice, by passes 3 and 4 (there "RT-401").

| | |
| --- | --- |
| Severity, confidence | **High** (attackers: Medium), high |
| Component | `sqlx-mysql` 0.9.1, `transaction.rs`, `begin`. Reached through every `pool.begin()` here: `session_store.rs:62`, `security_token_store.rs:164` and `:254`, `two_factor_store.rs:226`, `:266`, `:401` and `:420`, `base_store.rs:323`, `:439` and `:453` |
| Needed | MySQL, and an account of one's own. Open registration is enough. No special timing: random moments do |
| Not enough | No account: a wrong token or session is refused before a transaction starts |
| Databases | MySQL. PostgreSQL and SQLite: the same attacks found nothing |
| Normal host exposed | **Yes.** Axum drops the handler when the client disconnects |
| Whose defect | SQLx causes it. The library has to protect its users, because it opens these transactions and promises revocation at once |

**Cause.** `begin` sends `BEGIN`, waits for the answer, and only then notes that a transaction is open. If the future is dropped while it waits, the server has a transaction and SQLx does not know, so nothing ends it. The PostgreSQL driver notes it before waiting, and its comment names this very danger.

**Steps.** Sign in with an account of one's own. Send `confirm_password` requests, and close each connection after a few milliseconds.

**Evidence, checked again by the main session:**

| Attack | Result |
| --- | --- |
| Real sockets, `axum::serve`, pool of 10 | Run 1: one connection missing for more than 3 s after 30 requests. Run 2: the same. Run 3: starting a session through **another** pool failed, and the test ended after 60 s. Run 4: a write that reported success was invisible to others after 20 requests |
| Control: 1,520 requests that waited for the answer | No effect |
| Cancelled at each of 12 points, pool of 1 | At one point, a session revoked elsewhere was **accepted 20 of 20 times** through that connection, and a sign-out returned `true` while the session stayed alive elsewhere. PostgreSQL and SQLite: 0 of 12 |
| `confirm_password` given up at random, pool of 1 (pass 4) | Connection still missing after 70 s. Calls without a transaction: never, in 1,500 |

**Expected:** a dropped request leaves no trace. **Observed:** it leaves an open transaction, with old data and locks, for whoever uses the connection next.

**Why High:** revocation is a promise of this library, and here it fails silently. A user can also stop others for as long as they like. It cannot be aimed at a chosen victim, so it is not Critical.

**Suggested fix:** start transactions so that a connection dropped during `BEGIN` is closed and not reused, in one place for all stores. Tell hosts that their own transactions on MySQL have the same problem. Report it to SQLx.

## Medium

### RT-101: A second `with_password_validator` removes the first

| | |
| --- | --- |
| Confidence | High |
| Component | `identity_manager.rs:150`, `sign_in_manager.rs:129` |
| Needed | A host that calls it twice, as "adds a check" in the documentation invites |
| Impact | Passwords that the host believes are blocked are accepted. No error |
| Evidence | With one check, the password is refused. With two: `the banned password registers, sign-in Success`. All three databases |
| Whose defect | Library |
| Suggested fix | Keep and run all checks |

### RT-102: A check set on `IdentityManager` does not reach `SignInManager`

| | |
| --- | --- |
| Confidence | High |
| Component | `SignInManager::new` always builds an `IdentityManager` of its own; README, "Common passwords" |
| Needed | A host that uses both managers and sets the check only on `IdentityManager`. Not exposed: a host that uses `identity_manager()` of its `SignInManager`, as the examples do |
| Impact | `change_password` accepts blocked passwords. By reading, the same holds for different options, and each manager limits hashing on its own |
| Evidence | `IdentityManager refuses, SignInManager::change_password accepted the banned password`. All three databases |
| Whose defect | Library, API and documentation |
| Suggested fix | Build a `SignInManager` from an `IdentityManager`, and correct the README |

### RT-201: Changing the password in a session does not ask for the second factor

| | |
| --- | --- |
| Confidence | High |
| Component | `sign_in_manager.rs:609` |
| Needed | A stolen session of any age and the password, of a user with two-factor on |
| Impact | The thief changes the password and ends all other sessions of the owner. No new sign-in: that still takes a code. The owner can recover by mail |
| Evidence | `owner with old password: InvalidCredentials, owner's session live: false; thief's session live: true`. Control: `change_email` refuses the same thief with `ProofRequired`. All three databases |
| Whose defect | Library, and not documented |
| Suggested fix | Ask for a recent proof with a second factor if the user has one |

### RT-202: A changed address escapes `require_confirmed_email`

| | |
| --- | --- |
| Confidence | High |
| Component | `sign_in_manager.rs:710`, `session_store.rs:339`, `Principal::email` |
| Needed | A host with the option on (default: off) that trusts the address of a signed-in user, for example for access by domain |
| Impact | A user changes to an address of someone else and stays signed in. `Principal::email()` returns it without saying that it is unproved. The address is also taken from its owner |
| Evidence | `Principal::email = Some("ceo@victim.example"), confirmed = false`, still valid after three `confirm_password`. A new sign-in: `NotAllowed`. All three databases |
| Whose defect | Library, and not documented |
| Suggested fix | Change the address only once the new one is confirmed (R-20), or at least tell the host whether it is confirmed |

## Low

| ID | Finding | Component | Needed, impact | Decisive evidence | Suggested fix, whose defect |
| --- | --- | --- | --- | --- | --- |
| RT-103 | Limits for hash settings do not apply to stored hashes | `argon2_password_hasher.rs`, `bcrypt_password_hasher.rs`, `verify_password` | An imported or planted hash above the limits. Guesses at that user hold up all sign-ins. Argon2 memory: by reading only | One place, bcrypt cost 17: another sign-in takes 7.2 s instead of 15 ms | Refuse such hashes as damaged. Library |
| RT-104 | Users stored without `create` have no lockout, and the checklist is silent | `UserAccount::new` | Imports. Unlimited guesses | After 12 failures: `lockout_enabled=false, right password Success` | Checklist, or on by default. Shared |
| RT-105 | Long input is processed before cheap checks | `DefaultPasswordValidator`, `change_password`, `validate_user_name`, `normalize_role_name`, `authenticate` | A host without a small body limit. Time on the async thread, memory | 2 MB password: 16 ms on the async thread, before the session is checked. 2 MB role name: 1.05 s. 100 waiting sign-ins of 2 MB: 36 to 225 MB | Check length and session first, limit passwords at sign-in. Shared |
| RT-106 | Options switch protections off silently | `config.rs` | A mistake in configuration | `default_lockout_secs = 0`: 40 guesses, no lock. `max_failed_attemps: 3` is ignored | Refuse unknown keys, validate options. Library |
| RT-107 | Phone numbers are not checked | `set_phone_number`, `create` | Line breaks reach whatever sends messages. A null character gives 500 instead of 400 | `"+1555\r\nBcc: victim@example.com"` is stored | Refuse them. Library |
| RT-203 | `Policy::authenticated_within` accepts a password alone, though the checklist equates it with the manager's check | `authorization.rs:152`, `security-model.md:502` | Stolen session, password, a route guarded only so | `route allows=true manager=Some(ProofRequired)` | Correct the checklist, offer a policy that fits. Library, documentation |
| RT-204 | A pending enrollment outlives "sign out everywhere" and a new password | `two_factor_manager.rs:417`, `two_factor_store.rs:222` | A code, and two fresh stolen sessions within 10 minutes | `old pending device confirmed after revocation: true` | Tie it to stamp or session. Library |
| RT-205 | An unfinished sign-in hands out the user | `SignInAttempt::user`, `validate_security_stamp` | A host with sessions of its own that looks only at `user`: the second factor is skipped | `result=RequiresTwoFactor, validate_security_stamp accepts=true` | Make it hard to miss, document. Mainly host |
| RT-206 | The browser example loses the session after a change was stored | `examples/browser_app.rs`, `renewed_cookie` | A database error at the wrong moment. By reading, recovery codes are lost as well | `answer 500, new password Success, page 401` | Read before the change. Example |
| RT-302 | General store methods move an external login to another user | `UserLogin`, `Repository::update`, `bulk_upsert` | A host that passes data of a request to them. Documented | `update login -> Ok(())` | Clearer warning. Mainly host |
| RT-310 | Without foreign keys, rows of a deleted user stay and could serve a new user with the same ID | Migrations | A host that turns them off, and reuses IDs. That the grants come back follows from the query; it was not run | `rows left after deleting the user = 1` | Document. Host |
| RT-311 | `migrate` does not notice a dropped index or foreign key | `migrations.rs` | Someone changed the schema by hand. The index is what stops two users with one name | `library did NOT notice the missing index` | Document, maybe a check. Mainly host |
| RT-411 | `AddressLimit::suggested` lets everything through for password and email changes | `rate_limit.rs`, `web/limit.rs` | A host that relies on it there | 1000 of 1000 requests passed | Refuse at construction or give a limit. Library |
| RT-412 | The example in the `web::limit` documentation limits nothing if copied | `web/limit.rs:14` | It makes a new limiter in the handler. A comment says otherwise | 100 of 100 attempts passed, 20 expected | Take it from the state. Documentation |
| RT-413 | The CSRF form check reads up to 2 MiB, even if the host allows less | `web/csrf.rs` | Someone signed in. Memory per request | Limit 1 KiB, 1024 KB read | Respect the host's limit. Library |

## Informational

| ID | Observation | Next |
| --- | --- | --- |
| RT-108 | A password may equal the user name, and a validator does not see the user. `validate_email` accepts commas, angle brackets and invisible characters. Final sigma: `βόλοσ` finds `βόλος` | Consider |
| RT-207 | `confirm_password` resets the five attempts of a session. The limits per user hold | Correct the text |
| RT-208 | Signing out with a token that has just been renewed ends nothing and returns `false`. The example ignores that | Document |
| RT-209 | A proof time in the future counts as recent | Harden |
| RT-210 | `allow_clients_without_origin` stops only the session cookie, not a challenge cookie | Document |
| RT-211 | A `Bearer` header skips the origin check also for handlers that read another cookie. Only with a permissive CORS setup | Warn |
| RT-312 | A stricter isolation level makes parallel guesses fail with errors that are not counted. No wrong password was accepted | Documented; name the effect on lockout |
| RT-313 | MySQL with `found_rows` off refuses all sign-ins | Documented |
| RT-314 | Database errors contain values of the row. Responses do not | Documented (SEC-4) |
| RT-414 | All roles and claims are read for each request: 27 to 45 ms with 5,000 claims | Document a sensible number |
| RT-415 | CI actions are pinned by tag, not by hash. CI does not test `postgres` or `mysql` with a single extra feature | Harden |

Already known and seen again: hashes with other settings are recognizable by their time (SEC-3: bcrypt 238 ms, unknown user 15 ms); a counted failure takes about 1 ms longer on PostgreSQL and 2.5 ms on MySQL; the package contains private files (REL-2).

## Corrections to the attackers' reports

| Claim | Correction |
| --- | --- |
| RT-301 is Medium, "intermittent and self-damaging" | Raised to High: it needs 20 to 30 ordinary requests, and revoked sessions go on |
| Pass 4: only starvation observed, lost writes unproven | Proven by pass 3 and by the main session |
| Pass 3b: SQLite's default for foreign keys makes RT-310 easy | SQLite's own default is off, but SQLx turns them on. The host has to turn them off |
| Pass 3b: advises to rate RT-311 up to Medium | Low: it takes someone who changes the schema by hand |
| Pass 4: advisory list of 4 December | It is from 7 December |
| Pass 4: `web` without `mfa` not run | The existing tests that refuse a two-factor user a session ran with `sqlite,web` in the baseline |

## Attacks that were stopped

| Attack | Rounds on each database | Stopped by |
| --- | --- | --- |
| Sign-in during password change, reset, lockout, deletion | 120 × 4 sign-ins: no live session left | Stamps in one statement |
| Reset and confirmation tokens: twice, other user, other purpose, old address | 30 × 8 | Purpose and address in the hash, one statement |
| One code or recovery code for six operations at once | 300: never more than one success | `accept_code`, `use_recovery_code` |
| 60 wrong codes at once, a third cancelled | 300: five counted, then refused | Counted before compared |
| Sign out everywhere, password change, lockout against running renewals | 300 each: 0 survivors | Row locks, stamp check |
| Requests from other sites: 18 odd header values, 5 methods | 1 | `check_origin` |
| Planted, doubled, malformed cookies: 16 forms | 1 | Cookie parser |
| Look-alike names, roles, claims, IDs, keys, null characters | 1 | `normalize`, binary collations, text checks |
| Different ID types, nested layers, combined policies | 1 | 401 or 403 |
| Hostile sort and conflict columns, numbers at the limits | 1 | `checked_column`, limits |
| Collisions in the middle of bulk writes | 1 | Transaction |
| Races for a login and for a name | 30 | Unique indexes |
| Cancelled and panicking hashes | 250 and 40: no place lost | `HashingPool` |
| 145 sign-ins at once (SQLite only) | 2 settings: other requests under 1.5 ms (p95) | Limit and `Busy` |
| Forged `X-Forwarded-For`: 15 forms, 40,000 hops | 1 | Read from the right |
| 1,000,000 keys in the limiter | 1: memory stayed flat, a used-up key was kept | Eviction rule |

"1" means that each form was tried once: these are not races.

## Not confirmed, and not tested

- **Not attacked with code:** a secret that was moved to another user or read with a wrong key (H-210; existing tests cover it), migrations interrupted after each statement (existing tests), `renormalize_users` while users change.
- **By reading only:** Argon2 memory above 1 GiB (RT-103), the lost recovery codes (RT-206), a very late idle extension that could revive a session.
- **Not possible here:** real browsers with real CORS, two authenticator apps, HTTP/2 WebSockets, clock changes, a real proxy, MariaDB, Windows, a quiet machine for small time differences, several machines, days of load.

## Gaps in the test suite

Cancelled transactions on MySQL; two password checks; a check on a separate manager; stored hashes above the limits; unknown and extreme options; `change_password` and `authenticated_within` with two-factor on; `change_email` with `require_confirmed_email`; a pending enrollment after revocation; one code in different operations at once; control characters in phone numbers; the limiter example.
