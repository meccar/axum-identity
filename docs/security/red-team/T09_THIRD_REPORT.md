# External logins (third fix version): attack

**First line / severity gate: nothing above Low was found.** Every claim (1–6) and every past finding RT-T09-1..19 is held or fixed under my probes. One Informational observation is new.

- **Date:** 2027-01-02
- **Commit:** working copy `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-3` (no git; not the repo checkout `5750671`). `README.md` sha `fe77e9ba…`, `tests/contract/external_logins.rs` sha `3f8aff88…`. This copy is the **third** version of the external-login fix: its helper names (`find_by_provider`, `link`, `remove_logins`, `remove_every_way_in`, `take_over_unconfirmed`) differ from the second report's (`sign_in_with_provider`, `remove_all_logins`, `hand_over_unproved`), and it folds in the second report's fixes.
- **Scope:** README "External logins" (`Accounts`), "Giving an account back", password reset and confirmation sections; `UserLoginManager`, `UserTokenManager`, `SignInManager` (confirm_password/link), `IdentityManager` (reset/confirm/token), and the SQL stores. SQLite, PostgreSQL 17, MySQL 8.4. Cheap test hasher, default options, without `web`.
- **Verdict:** The five functions and their documented order held in every probe I ran. The null-character handling (RT-T09-6/16) is now complete across the store layer. No new break above Informational.
- **Blind/informed split:** I wrote Part 1 (blind) before opening anything in `s2/merge`. While blind I already knew RT IDs from comments in the copied README/tests/rules and from the commit titles in the session context; I state that here per the method. I then read `T09_REPORT.md`, `T09_SECOND_REPORT.md`, `security-model.md` (external logins + registration) and the earlier attack code for Part 2.

## Proof of concept

- `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-3/tests/redteam_logins.rs` (kept), copy at `/private/tmp/claude-501/s/833876648689/scratchpad/s2/redteam_logins_attack3.rs`. Standalone SQLite harness that re-implements the README `Accounts` verbatim and attacks it. 9 tests, all green.
- Server evidence: the project's own `tests/contract/external_logins.rs` (identical `Accounts` logic) RUN on Postgres and MySQL — see below. Target dir deleted; my containers removed; I changed nothing in `/Users/meccar/Projects/axum-identity`.

## Findings

### NEW-1: `update_if_unchanged` is the only store method that rejects a null-char id via `check_texts` rather than returning "unknown" (blind)

- **Severity:** Informational. Confidence high.
- **Where:** `src/infra/stores/user_account_store.rs:162` `update_if_unchanged` — no `has_null` guard, unlike its siblings; it is instead caught by `check_texts` at the top.
- **Preconditions:** Direct store-trait call with a `UserAccount` whose `id` contains `\0`. Unreachable through the public manager: `IdentityManager::save` calls `find_by_id` first (null → `UserNotFound`) before it ever reaches `update_if_unchanged`.
- **Evidence:** RUN `cargo test --test redteam_logins --features sqlite` → `claim6_update_if_unchanged_has_no_null_guard`: returns `Err(InvalidArgument("id of user_accounts contains a null character"))` on SQLite. `check_texts` runs on every backend before any bind, so this is a clean validation error, **not** a Postgres encoding fault and **not** a wrong-row match. Claim 6 is therefore upheld even here.
- **Normal host exposed:** No. Library hygiene only.
- **Fix:** Optional: add `has_null` for symmetry, or note that `check_texts` is the guard. No behaviour change needed.

## Verdict on each claim from the brief

| Claim | Verdict | Evidence |
| --- | --- | --- |
| 1 — after reset-by-mail + `remove_logins(None)` nobody else is in, even if a squatter's account was confirmed by a click | **Held** | Contract `after_every_reset_by_mail_nobody_else_is_in` (SQLite + PG + MySQL); my `claim3_takeover_then_repeat_refused`. The reset rotates the stamp (kills sessions/other tokens) and `remove_logins` removes logins + external tokens + rotates again. |
| 2 — "giving an account back" leaves nothing the thief changed/began (password, address, phone, 2FA, codes, logins, tokens, sessions, pending mail tokens, challenges) | **Held**, with two host duties | Contract `an_administrator_gets_a_thief_with_everything_out` asserts the thief's reset token → `InvalidToken` and `!has_token`. `remove_every_way_in` removes password, disables 2FA (which deletes TOTP + recovery codes + ends sessions), and `remove_logins(None)` removes logins + `user_tokens` + rotates the stamp (killing pending reset/confirm/email-change tokens and two-factor challenges, all gated by `security_stamp`). **Phone and the restored address are explicitly the host's step 1** ("Check the phone number too"); if the host skips it a thief's confirmed phone survives — documented, host responsibility. |
| 3 — `take_over_unconfirmed` leaves nothing of an earlier registrant and cannot empty/take/lock an account not yours | **Held** for the cases I tried | `claim3_*` tests: cased/normalised lookup confirms the **stored** address (no foreign mailbox confirmed); an already-used provider key is refused **before** emptying; repeat is refused (already confirmed); the `user.email != address` guard aborts if the address moved mid-way. Concurrent-link / two-at-once / crash-in-the-middle are covered by contract `nothing_that_begins_during_a_take_over_survives_it`, `a_change_during_the_recovery_is_not_confirmed`, and `linking_twice_changes_nothing` on all three DBs. |
| 4 — `link` needs the password, never links a dead session; cost of `confirm_password` | **Held / by design** | `claim4_link_wrong_password_ends_session_after_five`: `link` → `confirm_password` counts per-session attempts; 5 wrong ends that session (documented `MAX_SESSION_ATTEMPTS`), so guessing is bounded to 5 per session. `claim4_confirm_password_does_not_extend_absolute_lifetime`: `renew_session` rotates the token and resets attempts but does **not** touch `expires_at`, so it cannot keep a session alive past its 8 h cap. No lockout of the owner by an outsider: `link` needs a session token, which an attacker without the password cannot mint. |
| 5 — `remove_logins` loop cannot be kept running forever or shut the owner out repeatedly | **Held** | `claim5_remove_logins_terminates`. After the first `update_security_stamp` the attacker's sessions die and, post-reset, the password is changed, so no new login can be added (`link` needs `confirm_password`). The loop's second-look only re-iterates on a matching login, which an attacker without credentials cannot create. |
| 6 — null-char id is "unknown" in every store method on PostgreSQL | **Held** | `claim6_null_id_through_manager_is_unknown` + `claim6_null_id_in_token_and_twofactor_is_user_not_found` (SQLite; the `has_null` checks short-circuit before any SQL, so the result is DB-agnostic). Full store-method audit: every id-taking method has `has_null`, uses `check_texts`, or only binds a token hash. The lone `check_texts`-guarded case is NEW-1 above (clean error, not a fault). |

## Verdict on RT-T09-1..19

**Numbering note (important for the reviewer):** I use the brief's mechanical mapping (RT-T09-1..9 = T09_REPORT NEW-1..9; RT-T09-10..19 = T09_SECOND_REPORT NEW-1..10). The **repository's own** `RT-T09-N` labels in `tests/contract/external_logins.rs` and `security-model.md` are assigned by topic and do **not** line up one-to-one with this count (e.g. the repo's "RT-T09-17" test is about a change during recovery, while the mechanical RT-T09-17 is the `user_tokens` finding). Match by content, not by number.

| ID (mechanical) | Topic | Verdict |
| --- | --- | --- |
| RT-T09-1 | Linked login survives recovery | **Fixed**: `remove_logins` after *every* reset is now in text + the action table + tested. |
| RT-T09-2 | Provider-confirm lets registrant in | **Fixed**: `take_over_unconfirmed` empties first; "never link by address" warned. |
| RT-T09-3 | `remove_login` ends no session | **Held / documented** (the wrapper `remove_logins` ends sessions; single `remove_login` documented to need `update_security_stamp`). Contract test present. |
| RT-T09-4 | 2nd step records a password | **Held / documented**; contract `a_second_step_after_an_external_login_records_a_password` shows the password is still required where it matters. |
| RT-T09-5 | `UserLogin` deserialisable from request | **Held / documented** (API unchanged; README warns "never take a key or `UserLogin` from a request"). |
| RT-T09-6 | Null char = store error in 8 methods on PG | **Fixed**: all now guarded (`has_null`/`check_texts`). Confirmed by audit + `claim6_*`. |
| RT-T09-7 | `set_email` same address unconfirms, ends nothing | **Held / documented**; contract `setting_the_same_address_or_number_again_only_unconfirms_it`. |
| RT-T09-8 | Last way in removable silently | **Held / documented**; contract `removing_a_login_ends_no_session_and_can_take_the_last_way_in`. |
| RT-T09-9 | `REPEATABLE READ` more failures | **Held / documented** (worded generally). **Not re-checked** for per-method error counts. |
| RT-T09-10 | Victim confirms squatter's account; reset leaves squatter | **Fixed**: same as RT-T09-1 fix; contract `after_every_reset_by_mail_nobody_else_is_in` on all 3 DBs. |
| RT-T09-11 | Two-factor path race | **Fixed**: `find_by_provider` double-checks the login; contract `no_second_step_that_waits_during_the_recovery_gets_anybody_in` (careful vs control). |
| RT-T09-12 | "New password OR stamp" leaves password | **Fixed**: `remove_every_way_in` always removes the password; contract `removing_the_logins_alone_leaves_the_password`. |
| RT-T09-13 | Login linked from the window survives | **Fixed**: `link` post-`add_login` session check + `remove_logins` loops to the last stamp; sweeps `nothing_that_begins_during_a_reset_survives_it` etc. |
| RT-T09-14 | Steps don't say to check the address | **Fixed**: "Giving an account back" step 1 restores address + phone. |
| RT-T09-15 | Someone else's authenticator shuts owner out | **Fixed** for the admin path (`remove_every_way_in` disables 2FA); contract `the_authenticator_of_someone_else_goes_as_well`. Reset-only path still leaves 2FA on → owner needs an admin — **documented** ("only an administrator can give the account back"). |
| RT-T09-16 | 4 methods fail on PG for null id | **Fixed**: `issue_token` and `remove_two_factor` now `has_null`-guard; RUN `claim6_null_id_in_token_and_twofactor_is_user_not_found` → `UserNotFound`. |
| RT-T09-17 | Squatter's `user_tokens` survive hand-over | **Fixed**: `remove_logins(None)` calls `remove_tokens`; contract asserts `!has_token`. |
| RT-T09-18 | Proved address counts as unproved again | **Held / Informational**: still possible only if the host re-saves the same address with `set_email` (which unconfirms it); documented at line 118 of security-model. |
| RT-T09-19 | Smaller traps (already-linked error, add_password without password, proved-address) | **Fixed/Held**: already-linked now returns `Ok` (contract `linking_twice_changes_nothing`); `remove_every_way_in`'s final `has_password`/`two_factor_enabled` check catches a re-added password; `take_over_unconfirmed` reloads + compares the address. |

## Hypotheses not confirmed

| Hypothesis | Why not |
| --- | --- |
| A store method binds a null-char id straight to Postgres and faults | No: every id-taking method short-circuits on `has_null` or validates via `check_texts` first. |
| `confirm_password`/`link` can extend a session past its absolute lifetime ("keep alive") | No: `renew_session` leaves `expires_at`/`idle_expires_at` untouched. |
| An outsider (no password) can lock the owner out via `link`/`confirm_password` | No: `link` needs a session token; attempt-burning only affects the session the caller already holds. |
| `remove_logins` loop can be driven forever | No: after the first stamp rotation + reset the attacker has no live session or password to add logins. |
| A cased/Unicode email makes `take_over_unconfirmed` confirm a foreign mailbox | No: it confirms the *stored* address; `normalize` keeps lookalikes distinct. |

## Attacks that were stopped (and by what)

| Attack | Rounds / DB | Stopped by |
| --- | --- | --- |
| 5 wrong passwords in `link` | 5, SQLite | `count_session_attempt` → `end_exhausted_session` (session ended, no privilege gain) |
| `take_over` with an already-used provider key | SQLite | pre-check `find_by_login(...).is_some()` refuses before emptying |
| `take_over` repeat after success | SQLite | `email_confirmed` gate |
| Project sweeps: theft/hand-over, both directions, with new attacker actions in the gap | 732–1376 per DB (per second report) + my re-run of the contract suite: **PG 14/14, MySQL 14/14** | stamp check in session insert, second `find_by_login`, post-`add_login` session check, last stamp |
| Null guard on token/2FA/manager methods | all 3 (PG/MySQL via contract `hardening`+`external_logins`; SQLite via my PoC) | `has_null`/`check_texts` |

RUN commands: `cargo test --test redteam_logins --features sqlite -- --test-threads=1` → 9 passed. `DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh -c 'cargo test --test postgres --features postgres contract::external_logins ...; cargo test --test mysql --features mysql contract::external_logins ...'` → Postgres 14/0, MySQL 14/0.

## False positives

- My initial `claim6_update_if_unchanged` assertion expected `Ok(false)`; the method actually returns a clean `InvalidArgument` via `check_texts`. Corrected — this made claim 6 *stronger*, not weaker (NEW-1).

## Not tested

- Over HTTP / with a real provider or browser (`state`, OAuth callback as GET) — the crate has no external sign-in, so the host's steps were written by hand.
- My own PoC runs on SQLite only; server-DB evidence comes from the project's identical contract suite (PG + MySQL), not a re-port of my harness.
- RT-T09-9 per-method error counts under `REPEATABLE READ`/`READ COMMITTED`; isolation-level races generally.
- Custom ID types, custom stores, several processes, MariaDB, timing side-channels, default Argon2 settings.
- The phone-number residual in "giving an account back" (host step) and the squatter-sets-2FA-then-victim-resets lockout (documented as needing an admin) were reasoned, not newly exploited.
- Large random model-diff sweeps on PG/MySQL (the earlier reports' method) — I deliberately did not repeat those per the brief.

## Gaps in the test suite (observed)

- No test exercises the store-method null guard through a `UserAccount` that carries a security stamp *and* a request-shaped id on Postgres directly (the existing null test user has no stamp, so the call ends before the store — the same gap the second report flagged for RT-T09-16; the fix is in place but the guarding unit test for `issue_token`/`remove_two_factor` with a stamped null-id user is only in my PoC, on SQLite).
- No test tries the old password after a `update_security_stamp`-only give-back (the README's discouraged second choice).
- `update_if_unchanged` has no direct test for a null-char id at the store layer (NEW-1).

## Proposed lessons

- **When a fix renames and restructures the code under review, re-map every past finding to the new symbol names before judging it.** Evidence: the third version renamed `hand_over_unproved`→`take_over_unconfirmed` etc., and the repo's `RT-T09-N` labels no longer match the reports' `NEW-N`; verdicts are only safe if matched by behaviour. Belongs in: `.claude/rules/reporting.md`.
- **A defensive `check_texts`/validation guard can make a method look like it "lacks" a per-field null check while actually being safe; confirm which guard fires before calling it a gap.** Evidence: `update_if_unchanged` returns a clean `InvalidArgument`, not a Postgres fault. Belongs in: `.claude/rules/database.md`.
- **To prove a DB-agnostic short-circuit (e.g. `has_null` before any bind), SQLite alone is sufficient evidence — reserve scarce Postgres/MySQL runs for genuinely DB-specific behaviour.** Evidence: the RT-T09-16 fix was confirmable on SQLite because the guard precedes SQL. Belongs in: `.claude/rules/testing.md`.
