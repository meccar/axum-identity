# Remediation log (P-02, phase 4)

What was done about each finding of the [red-team report](RED_TEAM_REPORT.md). New entries are added; the report itself is never changed. **"Fixed" means: reproduced again by the remediation engineer, a test that failed without the fix and passes with it, and the change read by the main session.** "Attacked again" is a separate step, done by the attacker.

Nothing here is committed. The code is the working tree on top of `7c697ff`.

## High

| ID | Validation | Fix | Regression test | Attacked again | What is left |
| --- | --- | --- | --- | --- | --- |
| RT-301 | Real, High. On MySQL all 4 calls failed before the fix, on PostgreSQL and SQLite none | `TransactionConnection` in `src/infra/stores/transaction.rs`, used at all 10 places. On MySQL the connection is closed unless the transaction came to a clean end. Rejected: starting transactions in a task of their own, which still lost connections | `tests/contract/cancellation.rs`, `tests/mysql.rs` | By the engineer: real sockets, 3 runs of 35 s with 990 to 1,210 requests cut off: nothing lost. **By the attacker: closed.** 7 more manager methods given up at each of 9 to 25 points, and a real lock timeout inside a transaction. Not given up point by point: finishing a sign-in with a code, `disable`, new recovery codes, roles and claims, `migrate` | Transactions of the **host** on the same pool have the defect as long as the host does not set up its pool: DB-18, checklist |

## Medium

| ID | Validation | Fix | Regression test | Attacked again | What is left |
| --- | --- | --- | --- | --- | --- |
| RT-101 | Real, Medium | All checks are kept and run (`IdentityManager::with_password_validator`) | `guards.rs`: `every_added_password_check_applies` | **By the attacker: closed** | Nothing known |
| RT-102 | Real, Medium (lower end) | `SignInManager::from_identity_manager`; README corrected | `guards.rs`: `a_sign_in_manager_made_from_an_identity_manager_shares_its_rules_and_its_limit` | **Closed** with the new constructor. Two separate managers: as before, documented | Two managers made separately still do not know each other. Documented |
| RT-201 | Real, Medium | With two-factor on, `SignInManager::change_password` answers `ProofRequired` unless the session has a fresh proof with the second factor. Checked before anything about the password | `two_factor.rs`: `a_new_password_in_a_session_takes_the_second_factor_too`; browser example | **By the attacker: closed**, with a side effect: RT-601 | `IdentityManager::change_password` knows no session, so it cannot ask. Documented |
| RT-202 | Real, Medium with `require_confirmed_email` on, Low otherwise | New: `generate_email_change_token` and `confirm_email_change`. The old address stays until the new one is proved. `change_email` answers `NotAllowed` with the option on. `Principal::email_confirmed` | `email_change.rs` (new), with races; `an_unproved_address_does_not_get_around_the_demand_for_a_confirmed_one` | **By the attacker: closed.** 210 race rounds on each database. Left: RT-602, RT-605 | **Without the option, `change_email` still changes the address at once**, also a mistyped one. Documented |
| RT-501 | **New, found while fixing RT-301.** On MySQL without TLS, a request that is given up while its statement is being prepared for the first time can cost the connection for good. **No account needed.** Seen with answers in pieces of 1,400 bytes, the size of a network packet; still missing after 42 s. Cause: `prepare_statement` in `sqlx-mysql` 0.9.1 does not note that an answer is due | Single statements run through `execute_on` and the like in `transaction.rs`, on a guarded connection. On MySQL it is closed unless the statement came to an end. No extra round trip | `tests/mysql.rs`, with a proxy that stops the answer; a unit test that finds statements that run directly on the pool | By the engineer: pieces of 1,400 bytes, 0 lost at 41 points, 7 before. **By the attacker: closed.** About 11,500 requests given up in 8 s: another user always got through (how fast was not measured), and the server had at most 3 connections of this database | The host's own statements. From about 2,000 hang-ups a second the pool is starved, before the fix as well: a flood that a limit in front of the application has to stop |

## Low and informational

| ID | Validation | Fix | Regression test | Attacked again | What is left |
| --- | --- | --- | --- | --- | --- |
| RT-103 | Real, Low. The old code did compute a hash with more than 1 GiB | Stored hashes above what the constructors allow are an error before anything is computed, and end as `DamagedHash` | `guards.rs`, unit tests of both hashers, `tests/statements.rs` | **Closed**: 97 odd hash strings, both hashers | A hash just below the limit still takes seconds |
| RT-104 | Real, Low | `UserAccount::new` turns lockout on; `create` follows the option | `guards.rs` | **Closed** | Users inserted with SQL. Documented |
| RT-105 | Real, Low | Length and session are checked first; passwords over 64 KiB, or 4 × `max_length`, are wrong for everyone after one hash; long role names are not normalized | `guards.rs`, `roles.rs`, `role.rs`, `tests/statements.rs` | **Closed**: 2 MB passwords take the time of short ones, for known and unknown users (SQLite, release) | The host has to limit bodies |
| RT-106 | Real, Low | Unknown keys are errors, `IdentityOptions::validate`, called when options are read | Unit tests in `config.rs` | **Partly**: RT-702 | Options set in code are checked only if the host calls it |
| RT-107 | Real, Low | `InvalidPhoneNumber` for control characters, line breaks and more than 256 characters | `guards.rs` | **Closed** | Nothing known |
| RT-108 | Real, informational. Fixed in part | Addresses with commas, angle brackets and the like are refused | `guards.rs` | Partly, as documented | **Open:** a password may equal the user name; invisible characters in addresses; the final sigma |
| RT-411 | Real, Low | 60 per hour and address for password and email changes. A suggestion without an address limit no longer compiles | `the_suggested_address_limit_limits_every_action` | **Closed**, with a side effect: RT-651 | `AddressLimit::new` without one is the host's choice |
| RT-412 | Real, Low | The example takes the limiter from the state | The example itself: 100 requests, 10 pass | **Closed** | Nothing known |
| RT-413 | Real, Low | The host's `DefaultBodyLimit` counts | `cookies.rs`: `a_form_is_not_read_beyond_the_limit_of_the_host` | **Closed** for a limit outside `authenticate_with` | A limit on the route itself is not known yet at that point. Documented |
| RT-203 | Real, Low | `Policy::recently_authenticated` decides as the manager does; checklist corrected | `a_policy_asks_for_the_second_factor_as_the_manager_does` | **Closed**: agrees with the manager in 98 combinations | `authenticated_within` still accepts a password alone, and says so |
| RT-204 | Real, Low | The encrypted pending secret begins with a hash of session ID and stamp | `an_enrollment_ends_with_the_session_that_began_it`, `..._with_a_new_password_in_the_same_session` | **Closed**; for sessions from before session IDs see RT-604 | An older version cannot compute codes for authenticators set up with this one |
| RT-205 | Real, Low | `SignInAttempt::user` only for `Success`; otherwise `needs_second_factor`. The same for `TwoFactorAttempt` | `only_a_finished_sign_in_hands_out_the_user`. An old test expected the flaw and was changed | **Closed** in the library | The compiler does not warn hosts that read the old field |
| RT-206 | Real, Low | The example reads the settings of the cookie before each change | `browser_example.rs`: `a_failing_database_does_not_cost_the_session_or_the_recovery_codes` | **Closed** (SQLite) | Nothing known |
| RT-207 | Real, intended | Documented | A test that the limits per user go on | Behaves as documented | As described |
| RT-208 | Real | Documented; the example signs out by ID | `signing_out_by_id_also_ends_a_session_with_a_newer_token` | Partly: see RT-606 | `revoke_session` still returns `false` |
| RT-209 | Real | A proof more than 60 seconds ahead is refused | `a_proof_from_the_future_is_not_recent` | **Closed** | Nothing known |
| RT-210, RT-211 | Real, host | Documented where the host sees it | None | Behaves as documented | The behaviour stays |
| RT-302, RT-310, RT-311, RT-312, RT-414 | Real, host. RT-310 is confirmed in full: a new user with a reused ID gets the old role back | Documented, checklist | None | Not needed | The behaviour stays |
| RT-313, RT-314 | Documented before | None | Existing | Not needed | The behaviour stays |
| RT-415 | Real | The actions in CI are pinned to commits. CI tests PostgreSQL and MySQL with each single feature | The 12 combinations passed here | Not needed | CI has not run on it |

## Runs on the merged state

27 December 2026, code checksum `326751a4…0bfd`, all features, `REQUIRE_DB_TESTS=1`: unit 80, SQLite 315, PostgreSQL 302, MySQL 307, statement count 1, documentation 25 + 7. Nothing failed, nothing was ignored, nothing was "NOT RUN". Format, pedantic Clippy and `cargo doc` with warnings as errors: passed. Other feature sets, Rust 1.94 and the package: in the final run.

## Found while the fixes were checked

| ID | Severity | Found by | Finding | State |
| --- | --- | --- | --- | --- |
| RT-701 | Low | `security-auditor`, run on SQLite: 15 of 198 tokens | A token for a new address that is issued while `revoke_sessions` runs survives it. The insert checks the stamp, but not that the session is still live. Using it takes a second stolen session. Introduced with the fix of RT-202 | Fixed. The token carries the ID of the session that asked, covered by the hash; the confirming transaction demands that this session is live |
| RT-702 | Low, like RT-106, which it reopens. The code reviewer says Medium | `security-auditor` and `code-reviewer`, both run | `IdentityOptions::deserialize(value)` skips `validate`, because serde generates a method of the same name on the type. `from_str` and options inside another struct are checked. Gap in the fix of RT-106 | Fixed: `try_from` with a private type. A flattened `Option` hides the error: documented |
| RT-703 | Informational | `security-auditor` | README calls the confirmed change of address "planned" in one place | Fixed |
| RT-704 | Informational | `security-auditor`, by reading | `without_prefix` cuts any stored secret to its last 20 bytes, so one of another length, written by a host itself, would never work | Fixed: only values of exactly 52 bytes are cut |
| RT-705 | Low | `code-reviewer`, run | The test that nothing runs directly on the pool misses `pool().acquire()` and a call that is split over two lines, so RT-301 and RT-501 could come back unnoticed | Fixed: ignores white space, refuses `acquire` and `begin` |
| RT-706 | Low | `code-reviewer`, by reading | A race test in `email_change.rs` repeats every error for ever, and passes even if the confirmation never wins | Fixed: bounded, with fixed orders |
| RT-707 | Low | `code-reviewer` | `release-readiness-audit.md` and `PR_DESCRIPTION.md` describe the state before the fixes | Fixed |
| RT-708 | Low | Attacker, test gap | No test gives up the methods for the second factor, roles and claims at each point, or has a lock timeout inside a transaction | Fixed: `cancellation.rs` covers these methods, `tests/mysql.rs` has a real lock timeout |
| RT-601 | Low | Attacker, all databases | **Caused by the fix of RT-201.** Someone who knows only the password can keep the authenticator paused or disabled with wrong codes. The owner then cannot replace the leaked password in a live session, and right codes tried during the pause count against the session. A recovery code or a reset by mail still works | **Partly fixed.** Codes that were not checked no longer count in the session. The pause itself stays, as the price of RT-201: the owner needs a recovery code or a reset. Documented |
| RT-602 | Low | Attacker, all databases | A pending change of address outlives the single session that began it, for up to 24 hours. Enrollment had the same flaw (RT-204) | Fixed, with RT-701. A thief with a live session can still mail the owner a link: the page has to show the address and ask |
| RT-605 | Low | Attacker, all databases | The same as RT-701, measured: with one request at the same moment, 2 of 210 tokens survived on SQLite, 58 of 100 on PostgreSQL, 60 of 100 on MySQL | Fixed, with RT-701 |
| RT-603 | Informational | Attacker | The same as RT-704 | Fixed, with RT-704 |
| RT-604 | Informational | Attacker | Sessions without an ID, from before session IDs, share one binding for enrollment | Fixed: refused, the user signs in again |
| RT-606 | Informational | Attacker (SQLite) | If a thief renews the token before the owner signs out, the example answers 204 and the session of the thief stays | Fixed in both examples and README: 401 |
| RT-650 | Low | Attacker, all databases | The same as RT-702: 100 guesses, no lockout | Fixed, with RT-702 |
| RT-651 | Low | Attacker (SQLite) | **Caused by the fix of RT-411.** 60 requests without a session use up the address limit for password and email changes, for everyone at that address | Fixed: for these actions only requests with a session count. The example limits by user ID |
| RT-652 | Informational | Attacker, all databases | Addresses may contain a fullwidth comma and similar characters | Documented |

Code checksum after these fixes: `b0541ca5fe3c2667d6fda6010266959ef5e6220206cefdd87b6f47510db91f32`. All features, `REQUIRE_DB_TESTS=1`: unit 84, SQLite 334, PostgreSQL 319, MySQL 325, statement count and documentation tests, nothing failed (run by the engineer). Each fix was taken out in a copy, and its test failed. Attacked again (copy `a8`, all three databases): no fix could be broken, and RT-301 could not be reproduced with 1,500 dropped HTTP requests on each database. RT-601 stays partly fixed. Two of the changes had side effects:

| ID | Severity | Finding | State |
| --- | --- | --- | --- |
| RT-720 | Low | In the browser example, someone with a stolen session but without the password could use up the owner's password changes, because the new limit was by user ID | Fixed: by session ID. The address stays limited by user ID, because its answers tell who has an account: a thief can still use that one up while the session lives. Test fails without the fix |
| RT-721 | Low | **Caused by the fix of RT-602.** `revoke_sessions` could fail with a deadlock on PostgreSQL (3 of 500 forced races, 0 before), as it already did on MySQL (47 and 70 of 500) | Fixed: a deletion that the database ends because of a deadlock is repeated, up to 10 times. The test failed on both databases before. The attacker's own test afterwards: 0 of 1,000 failed on each |
| RT-722 | Informational | More than five requests at once still end a session during a pause of the authenticator | Intended, documented |
| RT-723 | Informational | Whoever has the session and the password can tell a pause from a wrong code | No guess is won, and `status` says it. No change |
| RT-724 | Informational | A null character in `asked_in`, passed to the store directly, is an error on PostgreSQL | Fixed: `false`. By reading, no test |

**RT-720 and RT-721 were attacked again by whoever fixed them, with the attacker's code, not by a fresh attacker.** A request that uses a session at the moment when it is ended can still fail with a deadlock error. It can be repeated.

## Phase 5: older findings and unused API

| ID | Result |
| --- | --- |
| IMP-1, IMP-5 | Fixed before this exercise. Attacked in passes 1 and 2: the public answer does not tell a damaged hash from a wrong password |
| SEC-3 | Low remainder: a hash with other settings takes another time to check, and registration tells taken names. Documented |
| REL-1 | **Open: the licence files need the name of the copyright holder** |
| REL-2 | Fixed: `include` in `Cargo.toml`. 173 files, and the package builds |
| REL-3 | Fixed: `auto_migrate`, `require_unique_email`, `IdentityConfig` and its types, options and key of `IdentityBuilder`, `is_persistent`, `LookupNormalizer`, `IdentityResult`, `IdentityErrorDescription`, `generate_random_bytes`, `Dialect::{placeholder, SUPPORTS_RETURNING}` are removed |
| REL-4 | Fixed: `make verify` ends with "NOT TESTED" for each database without a URL |
| REL-5 | Fixed: the Docker targets are removed |

Left for later, and documented as missing: membership by role name, replacing claims and batches of claims, users for a claim, a builder that makes the managers, `Role::concurrency_stamp` (stored, never compared).

## Afterwards

**REL-1 is fixed** (27 December 2026): the owner named "meccar" as the copyright holder, and `LICENSE-MIT` and `LICENSE-APACHE` were added. The package now has 175 files. No code changed.
