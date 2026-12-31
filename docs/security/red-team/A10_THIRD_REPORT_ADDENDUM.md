# Addendum to the red-team report — gap-closing runs (end-session change)

- **Date:** 2026-12-30
- **Scope:** the same changed parts (the `/sessions/{id}/end` route and `prove` helper, the new doc text, the new tests). RUN on SQLite (HTTP through the shipped router and at the library API) and, for the library claims, on PostgreSQL 17 and MySQL 8.4 in Docker via `scripts/with-databases.sh`. Feature set `sqlite/postgres/mysql` + `web,mfa`. Defences were removed in the scratch copy only (mutation testing); the copy was restored after each.
- **Verdict on the claim:** For the changed route the claim **HOLDS**, now with stronger evidence: without the password a thief ends no session; guesses stay capped at five per session under parallel, dropped and cross-route load; the two-factor code gate holds even while 2FA is toggled; and the owner is not harmed (persistent stays persistent, the new-token cookie is delivered on 404 and 500, and the owner gets a new password through a full-route flood — 30/30 without 2FA, 12/12 with 2FA). The only breakers of the *broader* "cannot keep the owner from signing in" remain NEW-1 (lockout DoS) and NEW-2 (authenticator pause), both **Low** and both bounded; item 7 below shows NEW-2 cannot be escalated to a durable lockout. The library doc claims are **true on all three databases**.

## Commands and numbers (all RUN)

| # | What | Command (abridged) | Result |
| --- | --- | --- | --- |
| 1 | Parallel + dropped guesses, counted (library, counting hasher, SQLite) | `cargo test --test redteam_addendum item1_parallel_dropped_guesses_counted` | 6 rounds × 40 parallel mixed `confirm_password`/`change_password`/`change_email`/`generate_email_change_token` on one stolen session, tail aborted. **password checks ≤5 every round (0–1 completed under the 5 ms test hasher); owner's other session ended: 0/6.** Control: `revoke_session_by_id` without a password ends a session (`ended=true`). |
| 1 | 2FA, thief has password, no valid code (HTTP) | `item1_2fa_password_no_code_capped` | 8 end attempts with password+wrong code → **all 401, 0 ended**. |
| 2 | Thief floods every route while owner acts — no 2FA (HTTP) | `item2_owner_gets_through_no_2fa` | **owner got through 30/30**; thief's empty-body `/sessions/{id}/end` → 422, wrong-password routes die on the thief's own 5-cap. |
| 2 | Same, 2FA on (owner confirms with a recovery code first) | `item2_owner_gets_through_with_2fa` | **owner got through 12/12** (reduced from 30 — see NOT TESTED; not a weakened defence); nothing stopped the owner. |
| 3 | Shared cookie (HTTP) | `item3_shared_session_owner_keeps_control` | A: owner `change_password` **204**, thief's shared old token → **401** (renewal killed it). B: thief's 5 wrong `/password/confirm` end the shared session **for the owner too (401)**; owner **re-signs-in 204**. |
| 4 | 2FA toggled during a no-code end (HTTP) | `item4_toggle_during_end_without_code` | control (2FA on, no toggle) **6/6 = 403**; race (disable from a 2nd session concurrent with the password-only end) over 15 rounds **violations = 0** (no 204 while 2FA still on). |
| 5 | Owner harm (HTTP) | `item5_persistent_and_cookies` | persistent login stays **persistent** after ending another; 404 **delivers the new-token cookie**, session still 200; 500 (DELETE trigger) **delivers the cookie**, session still 200, still 2 sessions. |
| 6 | Defence removal (mutation) | see table below | each new test catches its defect except one documented gap |
| 7 | NEW-2 depth (HTTP + library) | `item7_pause_depth` | 12 wrong codes → **paused**; authenticator **NOT disabled** (failed-count cannot reach 100 from one ≤5-min session); owner app-code while paused **401**; owner **recovery-code** sign-in + `/password/confirm`(recovery) + `/password/change` → **204**. |
| 8 | `reset_password` first password (PG, MySQL) | `with-databases.sh … redteam_pg/redteam_mysql c_reset_first_password` | **before=InvalidCredentials, after=Success** on **both**. |
| 8 | recovery codes survive new password **and** `revoke_sessions` (PG, MySQL) | `… c_recovery_survives` | **valid after new password = true, after revoke_sessions = true** on **both**. |
| 8 | sigma at registration / sign-in / lookup (PG, MySQL) | `… c_sigma` | both spellings + uppercase → `DuplicateUserName`, lookup and sign-in resolve to one account, on **both**. |

### Item 6 — defence removed in the copy; which new test fails

| Mutation (in the scratch copy) | New test run | Outcome |
| --- | --- | --- |
| 6a `end_session` skips `prove` (reuses the current token, no password check) | `ending_another_session_takes_the_password` | **FAILS (caught).** A wrong password now ends the session (204 where 401 expected). |
| 6a — same mutation | `a_thief_who_sweeps_sessions_does_not_stop_a_new_password` | **Still passes (NOT caught).** The sweep thief sends an empty body, rejected 422 at deserialization regardless of the proof check, so this test never exercises the gate. |
| 6b `end_session` drops the two-factor gate | `ending_another_session_takes_a_code_with_two_factor_on` | **FAILS (caught).** |
| 6c cookie dropped on the error arm | `a_failure_while_ending_another_session_does_not_cost_this_one` | **FAILS (caught).** |
| 6d a session *use* re-inserts (revives) the row after extending | `use_never_saves_a_session_that_is_being_ended` | **FAILS (caught).** |
| 6e `normalize` skips upper-casing non-ASCII | `both_forms_of_sigma_are_the_same_letter` | **FAILS (caught).** |

## Findings — new / corrected

### Correction to the first report (defence-removal)
I earlier wrote I could not remove defences; the coordinator corrected that. Done now (item 6): four of the five new tests catch their defect, and 6a is caught by `ending_another_session_takes_the_password`. This supersedes the first report's "Not tested: removing the defence in-copy".

### NEW-3 (test-suite gap): the sweep test does not guard the proof check — label: informed — Severity: Low (test quality)
- **Where:** `tests/sqlite/browser_example.rs::a_thief_who_sweeps_sessions_does_not_stop_a_new_password`.
- **Evidence:** RUN mutation 6a — with the password check removed from `end_session`, this test still passes; only `ending_another_session_takes_the_password` fails. The sweep thief sends `json!({})`, which fails `Json<Proof>` deserialization (422) independently of the proof gate, so the test would keep passing if `Proof::password` ever became optional or the gate were dropped. The regression protection for "a thief cannot end sessions" rests entirely on `ending_another_session_takes_the_password`.
- **Fix:** have the sweep thief also send a *wrong password* body and assert it never ends a session.

### NEW-1 (lockout DoS) and NEW-2 (authenticator pause) — unchanged, both Low
- NEW-1 stands as in the first report. NEW-2 is now **bounded** (item 7): a no-password thief with one fresh stolen session pauses the TOTP app (900 s) but **cannot reach the 100 failures that disable it** (the session goes stale after `fresh_proof_secs` = 300 s, and during a pause further wrong codes are not counted), and **cannot stop a new password** when the owner holds a recovery code (recovery-code sign-in → `/password/confirm`(recovery) → `/password/change` = 204). Without a recovery code the owner's app codes are refused while paused (401) — the documented RT-601 condition.

## Verdict on the library/doc claims (item 8)
- `reset_password` sets a first password: **true** (SQLite earlier; PG and MySQL now). 
- recovery codes outlive a new password and `revoke_sessions`: **true** on PG and MySQL (RUN). 
- sigma is one letter at registration, sign-in and lookup: **true** on PG and MySQL (RUN). 
- `revoke_sessions` under PostgreSQL REPEATABLE READ returns a serialization error (fails closed) / under MySQL READ COMMITTED can return Ok and leave a renewed session: **not re-run here** — the race harness and non-default isolation levels were out of this addendum's budget; independently confirmed on PG 17 / MySQL 8.4 in `docs/security/red-team/A10_SECOND_REPORT.md` Part 2 (RT-A10-3: e.g. MySQL RC 9/1200 for `confirm_email_change`, 17 for owner-driven `confirm_password`; PG RR serialization 24–59/300, fail-closed), and a password-less thief cannot cause it.

## NOT TESTED (addendum)
- `revoke_sessions` isolation behaviours (PG REPEATABLE READ serialization; MySQL READ COMMITTED survivor) — not re-run; cited from the independent second report (exact per-DB numbers there). Non-default isolation; the docs tell hosts to keep the default.
- item 2 with 2FA was run at **12 rounds** (not 30) and item 4's race at **15** (control 6): the shared machine was running the main session's full suite (8-way CPU contention, free disk ~16 GiB), making 30 rounds of real-Argon2 2FA flows impractical. Rounds were reduced, not defences; no cheap hasher was substituted for the HTTP flows (the shipped router's Argon2 was used). item 2 no-2FA ran the full 30.
- item 1's parallel-guess run used a 5 ms counting hasher and aborted the task tail; it proves ≤5 checks and owner-session survival but completed only 0–1 hashes/round, so the *parallel-cap* is better evidenced by the first report's HTTP run (24 parallel → all 401, session gone after five) plus the atomic `count_session_attempt` predicate.
- Network-paced (non-`oneshot`) HTTP, bcrypt, custom hasher/limiter/protector, and MariaDB — unchanged from the first report.

## Proposed lessons
- Mutation testing catches tests that pass for the wrong reason: the sweep test guards "thief cannot end sessions" but never exercises the proof gate (its thief 422s on an empty body). A negative test should fail when the specific defence it names is removed. Evidence: mutation 6a. Belongs in: `.claude/rules/testing.md`.
- On a shared, memory/disk-constrained host, prefer a cheap hasher for availability/race tests where the hash is not under attack (the rules permit it), rather than cutting rounds; cutting rounds weakens statistical power. Evidence: item 2/4 had to drop from 30 rounds under contention. Belongs in: `.claude/rules/testing.md`.
- A library "revive" bug is only reachable where the caller holds a full row to re-insert (6d needed `StoredSession` fields); `extend_session` alone cannot revive because it lacks the row — a useful structural defence to state explicitly. Evidence: mutation 6d had to be placed in `record_use`, not `extend_session`. Belongs in: `.claude/rules/security.md`.
