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

**CI, 27 December 2026.** The tests that give up a call at each of its waits demanded a least number of waits. An answer sometimes arrives before anyone has to wait, so the number is partly luck, and "Tests on every database" failed on `38cef07` (SQLite) and `d7ab411` (PostgreSQL). No check of what a cancelled call leaves behind failed. Now several calls in a row have to finish instead (`GiveUps` in `tests/common`). With half of the waits left out at random, the old tests failed in 5 of 5 runs on PostgreSQL and MySQL, and the new ones in 0 of 48 on all three. Without the guard for RT-301 and RT-501, 9 of 11 still fail on MySQL. The library did not change.

**RT-108, 28 December 2026: the first part is fixed.** A new password that is the user name or email address, in upper or lower case, is refused by `create`, `set_password`, `add_password`, both `change_password` and `reset_password`. A check of the host sees both through `PasswordValidator::validate_for`. Without a valid token, a reset still answers `InvalidToken`, so it does not tell whether a name was guessed. Test: `nobody_gets_their_own_name_or_address_as_a_password`. Invisible and fullwidth characters in addresses are still accepted. That is an accepted risk.

**Deadlock between different users on MySQL, 28 December 2026: fixed.** "Tests on every database" failed on `ec4d240` in `different_users_do_not_block_each_other`. This was a defect of the library, not of the test. A new token for a session changes the primary key of its row, so MySQL writes the entry in the unique index on `session_id` again, looks for duplicates and locks the gap next to it. Session IDs begin with the time, so sessions that started together are neighbours. Any change that gives a session a new token could fail with a deadlock error: password confirmation and change, and setting up, using or removing two-factor. Each transaction was undone as a whole.

- Fix: `20261228000100_session_id_index_not_unique.sql`, for MySQL only. The index is no longer unique. The IDs are random, and no code relies on it to refuse duplicates.
- Evidence: a program with 16 tasks, each with new users, had 25, 23 and 16 deadlocks in three runs with the unique index, and none in two clean runs without it (about 4,950 users). PostgreSQL had none with its unique index, in one run with 1,841 users.
- Test: `a_new_token_does_not_lock_the_sessions_of_other_users`. It waits for the lock without the fix, and passes with it.

`the_suggested_address_limit_limits_every_action` failed once on PostgreSQL and MySQL, on a very busy machine: the limiter gives attempts back with time, and the test did not allow for that. It does now. The limiter did not change.

**Outdated statements above, 29 December 2026.** This log is only added to, so they stay as they were written. Corrected here:

- "Nothing here is committed" and "CI has not run on it" (RT-415): all of that code is committed, with the fix of the deadlock, and CI passed on `163f3f1`. The change to the test of the address limit is not committed yet.
- REL-1 "Open": fixed. REL-2 "173 files": 178 now.
- RT-108: a password may no longer equal the user name. It is informational, as in the table above. The release decision had called it low.
- The two defects in SQLx behind RT-301 and RT-501: others have reported them, as [#4467](https://github.com/transact-rs/sqlx/issues/4467) and [#4427](https://github.com/transact-rs/sqlx/issues/4427). No fix was merged on 29 December 2026.
- Checksums and test numbers above belong to the states of their time. The present ones are only in the [release decision](../../PRODUCTION_RELEASE_DECISION.md#what-was-verified).

**Independent check of RT-720 and RT-721, 30 December 2026.** An attacker in a session of its own, without the earlier results, on `163f3f1`: [report](A10_REPORT.md). Its rules came from `CLAUDE.md` too, which hints at older defects. Whoever keeps this log repeated all of its attacks with the same results.

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| RT-A10-1 | High | A stolen session with a password proof at most 5 minutes old turns two-factor on for an account without it. The thief gets the recovery codes. The owner cannot sign in, change the password, or get back in with a reset | **Open.** Nothing was changed |
| RT-A10-2 | Low to medium | In the browser example, a thief can keep ending the owner's new sessions | **Open, not reproduced** |

- `mfa-design.md` (requirement 8) allows this 5-minute window on purpose, and the test `turning_two_factor_on_takes_a_fresh_proof_and_ends_other_sessions` checks that an older proof is refused. That the owner is then shut out for good was not written down anywhere, and nobody accepted it.
- The report calls a sentence in `mfa-design.md` wrong ("The attacker must know the password first"). That sentence is about guessing codes at sign-in, where it holds.
- `revoke_sessions`: 0 surviving sessions and 0 errors in 300 races on SQLite, 400 on PostgreSQL and 400 on MySQL, against a password confirmation. **Not attacked independently:** races against an email confirmation, a password change, two-factor and a sign-in.

**RT-A10-1, 30 December 2026: two more ways in, confirmed.** `change_email`, and `generate_email_change_token` with `confirm_email_change`, were a lead from reading. Against the unfixed code of `d763998`, a stolen session with a recent sign-in moved the address to the thief, who then reset the password and signed in, on SQLite, PostgreSQL and MySQL. In a session without a recent sign-in, both were refused with `ProofRequired`. **Still open on `develop`.** The fix is commit `3dbb537` on the local branch `claude/independent-attack-ac8583`. State and tests: [release decision](../../PRODUCTION_RELEASE_DECISION.md#rt-a10-1-three-ways-in).

On that branch, the log uses the name RT-A10-2 for the race against `revoke_sessions`, and dates its entries 29 December. Here and in the [report](A10_REPORT.md), RT-A10-2 is something else: a thief who keeps ending the owner's new sessions. That one has not been tested by anybody.

**RT-A10-1, later on 30 December 2026: fixed on `develop`, in `cb627ea`, not pushed.** It has the code of `3dbb537`, without the attack files and with corrected comments. `begin_enrollment`, `change_email` and `generate_email_change_token` take the current password on top of a fresh proof, counted like in `confirm_password`. Tests with all features: 344 on SQLite, 328 on PostgreSQL, 335 on MySQL. With the check taken out, all five tests in `tests/contract/takeover.rs` fail. The attack over HTTP, run once against this code, is refused. **Not attacked by anyone independent of the fix, and not run in CI.**

**RT-X1 (low): documented.** `find_recently_authenticated_user` also accepts a stolen session with a recent sign-in. Its documentation, the README and the checklist in the security model now say that the current password is needed as well before a change that could take the account over. The method did not change.

**The fix of RT-A10-1 was attacked, 30 December 2026.** By a session that did not write it, on `cb627ea`: [report](A10_FIX_REPORT.md). Whoever keeps this log read its attacks and repeated them, with 50 rounds for each race instead of 150, and 300 for some.

| Finding | Report | Repeated here |
| --- | --- | --- |
| RT-A10-1 | Held | **Held** on SQLite, PostgreSQL and MySQL: 91 calls without the password, none accepted, and never more than 5 passwords compared in one session. **Stays open:** see the [release decision](../../PRODUCTION_RELEASE_DECISION.md#the-attack-on-the-fix) |
| Races against `revoke_sessions` | Held with the default isolation levels | **The same.** The only sessions left came from a sign-in at that moment, as documented. On MySQL also 300 rounds for each of 9 requests: none left. The control, which deletes sessions one by one, left many |
| RT-A10-2 | Reproduced, and "the thief cannot prevent" a new password | **Reproduced:** 40 of 40 new sessions ended. **The second part is not shown:** in the test, the thief does nothing while the owner changes the password |
| RT-A10-3, new, low | On MySQL with `READ COMMITTED`, a session survives if it confirms a new address in a second session at that moment, 4 of 1,440 | **Wider than reported:** 2 of 288 for that case, and also `confirm_password` (1 of 300), `change_email` (1 of 300) and turning two-factor on (1 of 50, then 0 of 300). So it can be any request that gives the session a new token. The second `revoke_sessions` ended it in every case where that was tried |

**Cause of RT-A10-3, as the report explains it:** `revoke_sessions` deletes by user, and the new token moves the row while the `DELETE` runs. With `REPEATABLE READ`, MySQL's default, the locks prevent it. The [checklist](../../security-model.md#checklist-for-host-applications) already says to leave the isolation level. **Open:** nothing was changed.

One test of the attacker failed when run for both isolation levels at once, because it uses the same user names twice. Alone, each level ran. What is still missing is in the [brief for the second attack](A10_NEXT_BRIEF.md).

**Second attack on the fix of RT-A10-1, 30 December 2026.** By another session that wrote neither the fix nor the first attack, on `177abd4`, which has the same code as `cb627ea`: [report](A10_SECOND_REPORT.md), saved unchanged. Whoever keeps this log read its attacks and ran all of them again, on SQLite, PostgreSQL 17 and MySQL 8.4, with nothing "NOT RUN". Rounds for each race: 100 on SQLite and PostgreSQL, 300 on MySQL.

| Finding | Report | Repeated here |
| --- | --- | --- |
| RT-A10-1 | Held | **Held.** At most 5 passwords checked in one session, with 40 requests at once, also dropped ones. No success, on all three databases and over HTTP. The control without a count checked 40 of 40. **Only the owner can close it** |
| `revoke_sessions` in races | Held with the default isolation levels | **Held:** none left in 20,500 races, except new sign-ins at that moment, as documented. The control left 350 to 816 of 1,800 |
| A new password against a sign-in with the old one | Held | **Held:** no session with the old password was left. The control left some on every database |
| RT-A10-3 | Low. 17, 9 and 1 of 1,200, by operation (owner's `confirm_password`, `confirm_email_change`, `confirm_enrollment`). A thief without the password cannot cause it | **The same, and once also in the same session** (`confirm_email_change`, 1 of 300). 49 of 12,300 in all. A thief alone: 0 of 900. **But a thief who sends requests while the owner confirms the password makes it likelier:** 42 of 900 |
| RT-A10-2 | "Low to medium". The owner cannot change the password while a thief ends sessions: 0 of 60 | **Confirmed on all three databases, and worse over HTTP:** see below |
| Reset by mail against such a thief | Always works with the default isolation levels, also with two-factor | **The same:** 100 of 100 in each case. On PostgreSQL with `REPEATABLE READ`, 23 and 31 of 100 resets failed with a serialization error and changed nothing |

**RT-A10-2 through the router of the browser example**, on SQLite, 40 rounds for each line. The owner signs in and acts as fast as a program can:

| The thief looks for sessions | The owner changes the password | The owner first ends the thief's session, then changes it |
| --- | --- | --- |
| never (control) | 40 of 40 | 40 of 40 |
| without a pause | **0** | **1** |
| every 20 ms | **0** | 33 |
| every 100 ms | **2** | 38 |
| every second | 35 | 40 |

A person is slower than this program, and so gets through less often. The example has no reset by mail and no other way out. **So promise 1 of A-10 does not hold:** "a stolen session without the password cannot keep the owner from changing the password". Whoever keeps this log proposes **medium** ("a protection fails in part"). The owner decides.

**Corrections to the report**, which stays as it is:

- "No finding above Low" does not agree with its own "Low-Medium" for RT-A10-2.
- It says that the ending of sessions (P3.1) went through the router. The code calls the library. Only the repetition used the router.
- "Reproduced on 3 DBs" for RT-A10-2: its own numbers are from SQLite. The repetition has all three.

**New IDs.** Both were run by the report and again here, on all three databases:

- **RT-A10-4 (low), open.** A host that lets a user of `find_recently_authenticated_user` set a first password with `add_password` gives the account to a thief with such a session. No example does. The documentation of the method names user name and address, but not this. It belongs to RT-X1.
- **RT-A10-5 (low), open.** A thief with a recent session and **one unused code** can make new recovery codes. They still work as the second step after `revoke_sessions` and a reset of the password. They do not replace the password. The attack got its unused code by clearing the replay guard in the database, not by seeing one in time.

**Not tested:** what the report lists, and RT-A10-2 over HTTP on PostgreSQL and MySQL.

**RT-A10-2, later on 30 December 2026: fixed, not committed.** The owner decided to fix it before rc.1. In the browser example, ending another session is now `POST /sessions/{id}/end` instead of `DELETE /sessions/{id}`. It takes the current password through `confirm_password`, and with two-factor on also a code through `confirm_identity`: someone with the password and a stolen session could otherwise do the same. Five wrong passwords end the session that they come from. No library code changed. `revoke_session_by_id` and `revoke_sessions` still check no password. The README, their documentation and the checklist now say what to ask for.

- **Seen to fail before the fix:** `a_thief_who_sweeps_sessions_does_not_stop_a_new_password`. The owner got 401 in the first round.
- **Tried in a real browser** by the same session, through the page: no password, the Enter key and a wrong password ended nothing, and the right one ended exactly one session. Only without two-factor.
- **RT-A10-3, RT-A10-4 and RT-A10-5: documented**, together with errors from `revoke_sessions`. Nothing prevents them.
- **New tests without a defect behind them:** using a session while it is ended or cleaned up never brings it back. RUN with 300 rounds for each of 4 ways to end it, on SQLite, and with `READ COMMITTED` and `REPEATABLE READ` on PostgreSQL and MySQL. Both forms of the Greek `s` are one letter.

**Third attack, 30 December 2026, only on these changes.** By an agent that wrote none of them: [report](A10_THIRD_REPORT.md) and [addendum](A10_THIRD_REPORT_ADDENDUM.md), both saved unchanged. The addendum closes gaps of the report. Whoever keeps this log read the attacks and repeated them on SQLite.

| Question | Report | Repeated here |
| --- | --- | --- |
| End another session without the password | Held | **Held** |
| More than five guesses in a session | Held, but the parallel run finished 0 or 1 checks in each round, so it shows little | **Held, with an attack of its own over HTTP:** 40 requests at once in 8 rounds, half of them with dropped requests. Exactly 5 attempts were counted each time, and the owner stayed signed in. The control, 40 guesses in 40 sessions, counted 40 |
| New password while a thief uses every route | 30 of 30, and 12 of 12 with two-factor | **The same.** Here the owner signs in before the thief starts. The test above covers the sign-in |
| Two-factor turned off at the same moment | 0 of 15 got around the code | **The same** |
| Thief and owner share a cookie | The owner's new password ends it. A thief's five guesses end it for both, and the owner signs in again | **The same** |

| ID in the report | Here |
| --- | --- |
| NEW-1 | **No new ID.** A stranger who knows the user name can lock the sign-in for some minutes. That is the documented price of the lockout. The example has no reset by mail |
| NEW-2 | **RT-A10-6 (low), open.** Someone with a session stolen in the last 5 minutes, without the password, can pause the authenticator for 15 minutes with five wrong codes to `disable` or `regenerate_recovery_codes`. Known until now only for someone who knows the password (RT-601). They cannot disable it, and a recovery code still works. Repeated here. The code is older than this fix |
| NEW-3 | **Corrected.** The new test about the thief also passed without the password check, because its thief sent no password. Now it sends a wrong one, and fails if the check is taken out. RUN |

**Corrections to the report**, which stays as it is: the claim about errors of `revoke_sessions` on PostgreSQL and about `READ COMMITTED` was not run again. The evidence is that of the second attack.

**Only the owner can close RT-A10-2.**

**31 December 2026: the owner closed RT-A10-1 and RT-A10-2.** RT-A10-1 after two independent attacks on the fix, with CI passed on `aa7b5eb`. RT-A10-2 after one, before its fix was committed and before CI ran on it. RT-A10-3 to RT-A10-6 are not decided.

**31 December 2026, later: the owner accepted RT-A10-3 to RT-A10-6 for `0.1.0-rc.1` only.** Reasons: [release decision](../../PRODUCTION_RELEASE_DECISION.md#open-findings-and-accepted-risks). Before 0.1.0 they are decided again.

**RT-A10-2, 31 December 2026: committed as `86eee78`, and [CI passed](https://github.com/meccar/axum-identity/actions/runs/52878575425)** on `39b6ab9`, which has the same code.

## T-09: external logins and tokens sent by mail

**2 January 2027: [report](T09_REPORT.md), saved unchanged.** By an agent that wrote none of the code. NEW-1 to NEW-9 in the report are RT-T09-1 to RT-T09-9 here. All are open. The code is `5750671`, which is that of `0.1.0-rc.1` with files moved, so the findings count for the published version as well.

Whoever keeps this log read the code, the documentation and the output of the attacks on PostgreSQL and MySQL for RT-T09-1 and RT-T09-2, and agrees with both. The attacks were not run a second time. The design for external sign-in knew both dangers, but nothing warned the hosts of the present version.

**2 January 2027, later: fixed or documented, not yet checked independently.** By `security-remediation-engineer`. All nine were reproduced, RT-T09-5 by reading only, and the severities stand.

- **RT-T09-6 is fixed:** IDs, providers and keys with a null character are "not found" on PostgreSQL too. Besides the eight reported methods, 20 more had the defect. Test: `nothing_is_found_or_removed_for_a_null_character`. It fails on PostgreSQL with the checks switched off.
- **RT-T09-1 to -5 and RT-T09-7 to -9 are documented. The behaviour of the library has not changed.** The README has functions for signing in, linking, unlinking, recovery and clean-up, and `tests/contract/external_logins.rs` tests exactly those on SQLite, PostgreSQL 17 and MySQL 8.4. Each of six steps was removed once on SQLite, and a test failed every time.
- **Remaining:** adding a login and checking the session are two steps, so a crash in between can leave a login that was added during a recovery. Whether the library gets operations of its own for this is for the owner to decide.

## I-14: the codes of `IdentityError::code`

**2 January 2027: [report](I14_REPORT.md), saved unchanged.** By an agent that wrote none of the code. Nothing above low, on the three databases.

| ID in the report | Here |
| --- | --- |
| NEW-1 | **No new ID.** The codes tell a taken name from a taken address, where the HTTP answer says only "conflict". That is their purpose, and the documentation names the codes that reveal an account |
| NEW-2 | **RT-I14-1 (low).** The advice in the security model for hiding registered addresses was incomplete, because of the answer at sign-in. Older than the codes, so also in `0.1.0-rc.1`. The advice and the documentation of `code` are completed. Not yet checked independently |
| NEW-3 | **No ID.** The middleware answers in plain text. Now documented |
| NEW-4 | A negative result: nothing that a caller controls reaches the answer |

**Corrections to the report**, which stays as it is:

- It says that it tested an older copy, and that the repository was ahead. That is wrong. The repository did not have the codes at all at that time. RUN: the source of the attacked copy equals that of the change under review. The checksums in the report match neither file.
- It calls NEW-2 documented. The documentation said that `NotAllowed` confirms a password, but not that this undoes the advice about registration.

## T-09: the second attack

**2 January 2027: [report](T09_SECOND_REPORT.md), saved unchanged.** A fresh agent attacked the fix on the three databases. The functions and their order held when the host follows the whole text, but the text has gaps. **RT-T09-1 and RT-T09-6 are fixed only in part.** RT-T09-2 to -5 and RT-T09-7 to -9 held.

NEW-1 to NEW-10 in the report are RT-T09-10 to RT-T09-19 here. RT-T09-10 is medium, RT-T09-11 to -17 are low, RT-T09-18 and -19 are informational. All are open.

**2 January 2027, later: the second round of the fix, not yet checked independently.** All ten findings were confirmed.

- **RT-T09-10 (medium):** the README now removes all external logins after every password reset by mail, because a confirmed address does not show who registered the account.
- **RT-T09-11 to -15, -17 and -19:** the functions of the README were rewritten so that they check by themselves: the login again after the user was read, the address that was proved, and that no login is left after the last stamp. A new function removes every way in when an administrator gives an account back.
- **RT-T09-16:** 18 more store methods treat an ID with a null character as unknown on PostgreSQL.
- **RT-T09-18:** documented. A change of behaviour is for the owner to decide.
- **Tests:** they pause each side at every wait, and have permanent controls without the protection. 12 protections of the README functions were removed one at a time on SQLite, and a test failed each time. RUN: 379 tests on SQLite, 357 on PostgreSQL and 364 on MySQL passed.
- **Remaining:** a crash between two steps can leave a login. Only operations in one transaction would close that.

**2 January 2027: the third attack, [report](T09_THIRD_REPORT.md), saved unchanged.** By a fresh agent, on the second round of the fix. Nothing above informational. NEW-1 there gets no ID: a store method answers a null character with a clean error, as documented.

**It is weaker evidence than its verdicts sound.** Its own attacks ran on SQLite only, without pausing requests. For PostgreSQL and MySQL it ran the tests of the project. So RT-T09-10 does not count as checked by it. The agent of the second attack repeats its own method on the new version.

**Corrections:**

- The numbers in this log are right: NEW-8 of the second report is RT-T09-17, the stored tokens, and the address that was proved belongs to RT-T09-19. Some comments and a table of the fix had them the wrong way round. The attacker noticed this.
- The report misses a test of the null character with a user that has a stamp. It exists: `nobody_is_changed_for_a_null_character`.

**2 January 2027: the fourth attack, [report](T09_FOURTH_REPORT.md), saved unchanged.** The agent of the second attack repeated its method on the second round of the fix, on the three databases. Each sweep has a control that finds something. NEW-11 to NEW-14 in the report are RT-T09-20 to RT-T09-23 here. All are open.

| ID | Severity in the report | Subject |
| --- | --- | --- |
| RT-T09-20 | High | The order of the steps in "Giving an account back": the address |
| RT-T09-21 | Medium | `remove_logins` with one login does nothing if its display name differs, and says it succeeded |
| RT-T09-22 | Medium or low: the report names both | A stored token that is written during a recovery stays |
| RT-T09-23 | Low or medium: the report names both | `take_over_unconfirmed` cannot be called again after a crash in the middle |

**All four are in functions and steps of the fix itself, which was never committed or published.** RT-T09-10, -11, -13, -15, -16, -18 and -19 held. RT-T09-12 and -14 held except for RT-T09-20, and RT-T09-17 except for RT-T09-22.

**2 January 2027, later: the third round of the fix, not yet checked independently.** All four findings were confirmed. Whoever fixed them rates RT-T09-20 high, and RT-T09-21 to -23 low.

- **RT-T09-20:** giving an account back is now one function. It empties the account first and restores the checked address last. Taking over an unconfirmed account did not check it again after linking. It does now.
- **RT-T09-21:** logins are compared by provider and key.
- **RT-T09-22:** stored tokens are removed last, and storing one checks the session again.
- **RT-T09-23:** a take-over that stopped halfway can be repeated.
- **Tests:** RUN, 384 on SQLite, 362 on PostgreSQL and 369 on MySQL passed. Each of eight new protections was removed once on SQLite, and a test noticed.
- **Remaining:** a crash between two steps can leave a login or a token. A [design](../../external-logins-design.md) for operations in one transaction waits for the owner.

**2 January 2027: the design was reviewed before it is built.** [Architecture](T10_DESIGN_ARCHITECTURE_REVIEW.md): build with changes. [Security](T10_DESIGN_SECURITY_REVIEW.md): as drafted, it would have needed a fourth round. Both by reading only. The changes are in the [final design](../../external-logins-design.md). The security review has findings of its own:

| ID | In the review | Severity | Subject |
| --- | --- | --- | --- |
| RT-T09-24 | NEW-1 | High | Taking over an unconfirmed account removes its second factor. **Only in the unpublished README code**, and its test expects it |
| RT-T09-25 | NEW-5 | Medium | The same function hands over roles and claims. Only in the unpublished README code |
| RT-T09-26 | NEW-6 | Medium | The README does not tell hosts to bind linking to the browser and session that started it |
| RT-T09-27 | NEW-14, point 7 | Low | Wrong passwords in a session are counted for each session only, not for the user. Exists today |

NEW-2 is about RT-T09-1 and RT-T09-10: whether the old `reset_password` removes logins too is for the Product Owner. The other points are requirements for the design, not findings in existing code.

**2 January 2027: decision of the Product Owner on NEW-2 of the security review.** `reset_password` will also remove external logins and stored tokens. This changes the behaviour of an existing method, as a security fix. Being built, not checked yet.

**2 January 2027: the methods are built, and the code was reviewed, [report](T10_CODE_REVIEW.md), saved unchanged.** By a fresh `code-reviewer`, by reading only: ready with changes, nothing above low. NEW-1 to NEW-6 are being changed before the code goes into the repository, so they get no IDs here. Not proven on PostgreSQL and MySQL: Docker hangs, and `nobody_gets_around_the_removal_of_one_login` failed or hung on MySQL, cause unknown. In reply to the last section of the report: the author removed each protection once on SQLite, and a test noticed each in the end.

**2 January 2027: the attack on the methods in the library, [report](T10_ATTACK_REPORT.md), saved unchanged. SQLite only.** Nothing above low. PostgreSQL and MySQL are NOT TESTED, because Docker hangs. It attacked `218bd20`, before the changes from the code review.

| In the report | Here | Severity | |
| --- | --- | --- | --- |
| NEW-1, NEW-2 | none | Low | Already changed after the code review (its NEW-2), not attacked again |
| NEW-3 | RT-T09-28 | Low | The phone number after a reset by mail |
| NEW-4 | RT-T09-29 | Low | A recovery takes longer with every stored token |
| NEW-5 | none | Informational | Missing answers in the README |

RT-T09-27 is still open.

**2 January 2027, after Docker was restarted:** the final code ran on PostgreSQL and MySQL for the first time. RUN, each backend alone with `web`, `bcrypt` and `mfa`: MySQL 387 passed, among them `nobody_gets_around_the_removal_of_one_login`, whose earlier failure is not explained further. PostgreSQL 379 passed, 1 failed: `an_address_that_becomes_free_is_taken_or_refused`.

- **Cause:** the test, not the library. It recognised a moment by a lock that PostgreSQL frees as soon as a statement fails. Two new tests now force that moment.
- **After the change:** SQLite 402, PostgreSQL 382, MySQL 389 passed. The `external_` tests passed 5 of 5 times on both servers.
- **Removals:** seven protections on PostgreSQL and nine on MySQL were removed, one at a time. A test noticed each.

**3 January 2027: the attack repeated on PostgreSQL and MySQL, [report](T10_ATTACK_SERVERS_REPORT.md), saved unchanged.** By the agent of the attack on SQLite, on `eef5390`, which contains the changes from the code review. Nothing above low at the default isolation levels. Each sweep has a control that finds something, except two that the report names.

| In the report | Here | Severity | |
| --- | --- | --- | --- |
| RT-T09-9, on the new methods | RT-T09-9 | Low in this report, informational in the first | On PostgreSQL with a stricter isolation level than the default, `recover_account_without_proof` and the methods like it can fail. The checklist names them now, and a comment in the code promises less |
| NEW-4, on servers | RT-T09-29 | Low | 10,000 stored tokens: 2.2 s on PostgreSQL and 4.3 s on MySQL. Documented, not changed |
| NEW-6 | RT-T09-30 | Informational | A role or claim that is granted during a claim can stay with the account. Documented now |

NEW-1 and NEW-2 of the attack on SQLite were attacked again on the three databases, and are gone. RT-T09-27 is still open.

**3 January 2027: the changes after the first code review were reviewed, [report](T10_SECOND_CODE_REVIEW.md), saved unchanged.** By a fresh `code-reviewer`, by reading only, on `744e582`: ready, if the run of all tests passes. Its three points are informational and get no IDs here. NEW-3, two documents, is corrected with the change. NEW-1, no test uses up all retries, and NEW-2, the time limit of a test, go to the backlog.
