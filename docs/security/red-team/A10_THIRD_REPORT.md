# Browser-example "end another session needs the password" change: red-team attack

- **Date:** 2026-12-30
- **Commit:** aa7b5eb (`develop`) plus the uncommitted changes in `attack-changes.diff` (the `/sessions/{id}/end` route, `prove` helper, new doc text, and the new tests).
- **Scope:** the changed parts only — `examples/browser_app.{rs,js,html}`, the new doc comments in `src` and `README.md`, and the three new tests. Backends: the example is SQLite-only and all HTTP PoCs ran on SQLite; two library-claim PoCs ran on SQLite (their logic is Rust-side and DB-agnostic). Feature set: `sqlite,web,bcrypt,mfa`. PostgreSQL/MySQL not run by me (see NOT TESTED).
- **Verdict:** For the core claim — **HELD**: a thief with a stolen session but no password cannot end the owner's other sessions, cannot exceed five guesses per session, and with two-factor on a password without a code is refused. For the broader claim "cannot keep the owner from signing in" — **BROKEN, but only through the already-documented auto-lockout class (Low)**: a stranger who knows just the user name blocks the owner's sign-in to the example; and a no-password thief with a fresh stolen session can pause the owner's authenticator. No new finding above Low. The new library/doc claims I checked are **true**.

When this agent opened the past-findings material: only in Part 2, after writing the blind analysis. CLAUDE.md and the `reporting.md`/`workflow.md` rules were loaded from the start and mention finding IDs (RT-A10-1, RT-705, RT-702); I had that context before Part 2 but read no `docs/` content until Part 2.

## Findings

### NEW-1: A stranger (user name only) locks the owner out of sign-in; the example has no recovery path — label: blind (confirmed), then informed (matched to known class)
- **Severity:** Low (documented inherent lockout tradeoff; host-tunable; no durable account takeover)
- **Where:** `examples/browser_app.rs` `login` (passes `lockout_on_failure = true`) with default `IdentityOptions` (lockout enabled, `max_failed_attempts = 5`, `default_lockout_secs = 300`).
- **Preconditions:** knowledge of the user name only. No session, no password. A single source IP is enough.
- **Evidence:** RUN (SQLite) `cargo test --test redteam_end_session thief_locks_owner_out_with_wrong_logins`: eight wrong-password `POST /login` for "alice" from one IP all returned 401 (no 429 — well under the 60/300 s address and 10/h address+account limits); the owner's **correct-password** login from a different IP then returned **401 "sign-in failed"** (auto-locked for 300 s). This directly contradicts the brief's "cannot keep the owner from signing in". It is a variant of the known availability class: `A10_SECOND_REPORT.md` P3.2 already notes "the thief's failed sign-ins can trip the owner's auto-lockout; the owner (own mailbox) clears it with `reset_access_failed_count`", and the new README line admits "an automatic lockout … strangers can cause one". The twist the fix does not remove: the **shipped example has no password-reset / `reset_access_failed_count` route**, so within the example a swept-out owner has no in-example recovery; a real host with reset-by-mail does. With the new fix the thief can no longer evict the owner's live session, so this bites mainly when the owner is not already signed in.
- **Fix:** none required in library code; it is a design tradeoff. If the example wants to honour its own claim, document that lockout lets a stranger delay sign-in, and/or ship a reset path. Host responsibility.

### NEW-2: A no-password thief with a fresh stolen session can pause the owner's authenticator — label: blind (confirmed), then informed (broadens RT-601)
- **Severity:** Low (availability; recovery codes still work; no takeover)
- **Where:** unchanged routes `/two-factor/disable` and `/two-factor/recovery-codes` → `TwoFactorManager::disable` / `regenerate_recovery_codes` → `require_factor` → `check_factor` → `count_code_attempt` (`pause_after = 5`, `pause_secs = 900`). These routes take only a code plus a *recent* session; they do **not** take the password.
- **Preconditions:** a stolen session authenticated within `fresh_proof_secs` (300 s). No password, and **no valid code** — five wrong codes suffice. The two routes carry no rate-limit layer in the example.
- **Evidence:** RUN (SQLite) `cargo test --test redteam_end_session no_password_thief_probes_authenticator_pause`: thief holding the owner's fresh cookie, no password, sent six wrong codes to `/two-factor/disable` (all 401); `TwoFactorManager::status` afterwards reported `paused_until = Some(..)` (was `None`). The owner could still sign in with a recovery code (`/login/code` → 204), so it is a TOTP denial-of-service, recoverable. This **broadens RT-601**: that finding's precondition was "someone who knows **only the password**"; here neither the password nor a valid code is needed, only a fresh stolen session. The attempted end-session route cannot do this — `prove` checks the password first (confirmed in NEW-3), so it is specific to the unchanged 2FA-settings routes.
- **Fix:** optional hardening — gate `/two-factor/disable` and `/two-factor/recovery-codes` on a fresh password proof too, or rate-limit them. Host/library-design, not a defect in the changed code.

### The core claim held (no finding) — label: blind
- **`end_session` password gate is sound.** RUN `end_session_2fa_gate_holds`: with 2FA on, `{password}` (no code) → **403** (`ProofRequired`); `{password, code:""}` → **401** (empty code treated as wrong, not success); `{password, code:"000000"}` → **401**. `prove`'s result gates `revoke_session_by_id` via `?`, and the SQL filters on `user_id`, so another user's session cannot be reached (existing test `ending_another_session_takes_the_password` covers the cross-user 404).
- **Five-guess cap holds across routes.** RUN `guesses_do_not_exceed_five_across_routes`: alternating wrong passwords between `/sessions/{id}/end` and `/password/confirm` kept the attacker's own session alive for exactly **5** rounds, then it died; **0** wrong guesses accepted. Both routes count against the attacker's own session (`count_session_attempt`, atomic `WHERE attempts < 5`); parallel excess is impossible by that predicate (corroborated by `A10_SECOND_REPORT.md` P1.9: 24 parallel → all 401, session gone after five).

### Library/doc claims checked — all true — label: informed
- **`reset_password` sets a first password.** RUN `reset_password_sets_a_first_password`: a passwordless user inserted via the store; `password_sign_in` before reset → `InvalidCredentials`; after `generate_password_reset_token` + `reset_password` → `Success`. Matches the new README/`sign_in_manager`/`add_password` doc lines (RT-A10-4 area).
- **Both forms of sigma are one letter.** RUN `sigma_forms_are_one_letter`: with `allowed_user_name_characters = "βόλοςσΒΌΛΟΣ"`, lookups for `βόλος`, `βόλοσ`, `ΒΌΛΟΣ` all resolve to the first account and re-registration of each → `DuplicateUserName`. Normalisation is Rust-side (NFC + uppercase, both σ/ς → Σ), so SQLite verification covers the logic on every backend.
- **`add_password` / recovery-codes-outlive / MySQL-READ-COMMITTED / PG-serialization doc claims:** confirmed by READ against `A10_SECOND_REPORT.md` (P1.7 add_password first-password; P1.4b recovery codes survive a reset; Part 2 RT-A10-3 on MySQL READ COMMITTED and the PG REPEATABLE READ serialization-fail-closed). The new doc text matches those run results; the warnings do not weaken defaults (they tell hosts to *keep* the default isolation).

## Hypotheses not confirmed
| Hypothesis | Why it failed |
| --- | --- |
| Thief ends the owner's other session via `/sessions/{id}/end` without the password | `prove` runs first; its `Err` propagates via `?` before `revoke_session_by_id`. 422 (missing password), 401 (wrong), or 403 (2FA, no code). |
| Mixing `/password/confirm` + `/sessions/{id}/end` yields >5 guesses | Both count against the same session counter; capped at 5. |
| 2FA gate bypass with `code:""` or a stray code when 2FA off | Empty/stray code → 401/409, never a successful revoke. |
| Thief uses up the owner's **password-change** limit | Keyed by the attacker's own session; the thief's own session dies after 5. |
| TOCTOU on the 2FA status check vs `prove` lets a password-holder skip the code | No code → immediate 403; with a code, `confirm_identity` checks the factor; mid-disable → `TwoFactorNotSetUp`, uncounted, no revoke. |
| Thief exhausts the owner's **sign-in** account limit from one IP | `address_and_account` caps one IP at 10/h of the 50/h account pool; the owner's own IP keeps its 10/h. (Lockout, NEW-1, is the real sign-in DoS, not rate-limit exhaustion.) |

## Attacks stopped (by what, rounds, DB)
| Attack | Stopped by | Rounds / DB |
| --- | --- | --- |
| Guess passwords via the new route | `count_session_attempt` 5-cap; session deleted on 5th | 10 sequential rounds, SQLite |
| Guess with 2FA on | `ProofRequired` gate + `confirm_identity` factor check | 3 bodies, SQLite |
| No-password thief ends another session | `prove` `?`-gate | covered by existing + my gate test, SQLite |

## False positives (my own)
- `end_session_2fa_gate_holds` first failed with `NotAllowed` — a **test-setup** bug: `create_session` refuses a 2FA-enabled user, so I could not pre-make a target session that way. Fixed by targeting a dummy session id (the gate runs before any revoke). Not a product issue.
- My assertion style in NEW-1/NEW-2 is inverted (the test "fails" to flag the finding); the finding is in the printed evidence, not the pass/fail.

## Not tested
- **PostgreSQL and MySQL** for anything: the example is SQLite-only, and the machine was already running the main session's `make verify` + `scripts/with-databases.sh` (its own PG/MySQL containers, ports 32791/32792 — I did not touch them). Starting a second DB pair on a memory-constrained shared host was unsafe, so the MySQL `READ COMMITTED` / PG serialization doc claims are READ-confirmed against `A10_SECOND_REPORT.md`, not re-run by me.
- **Parallel/dropped** guessing on the new route specifically (relied on the atomic counter + the prior report's HTTP parallel run).
- **Network-paced** (not in-process `oneshot`) attacks; proxy/`X-Forwarded-For`; bcrypt and custom `PasswordHasher`/`RateLimiter`/`SecretProtector`.
- **The new idle-race contract test** `use_never_saves_a_session_that_is_being_ended` was read, not run: it asserts the outcome (session gone, 0 tokens) regardless of interleaving and only guarantees overlap "at least once across 20 rounds" via the `successes` accounting (no barrier, sleep 0–1800 µs). Adequate but timing-dependent — a mild test-quality note, consistent with the file's own comment.
- **Removing the defence in-copy**: I did not edit source (repo rule). The "without the defence" control is the pre-fix `DELETE /sessions/{id}` route (now 404) and `A10_SECOND_REPORT.md` P3.1 (thief ended 60/60). The library method `revoke_session_by_id` itself checks no password (READ) — the defence lives entirely in the example handler, which is the point the new docs make.

## Proposed lessons
- When a security control is added to *example/handler* code rather than the library method, test both: that the handler gate holds, and that the bare library method is still unguarded (so hosts who call it directly are the exposed party). Evidence: the whole defence here is in `end_session`, not in `revoke_session_by_id`. Belongs in: `.claude/rules/security.md`.
- A claim like "cannot keep the owner from signing in" must be tested against *all* availability vectors, not just the one the change addresses: auto-lockout (NEW-1) and authenticator-pause (NEW-2) block the owner by routes untouched by the fix. Evidence: both reproduced on SQLite. Belongs in: `.claude/rules/security.md`.
- Race/overlap tests whose main assertion holds regardless of interleaving can pass without ever hitting the window; require an explicit barrier or a counter that proves the overlap occurred, as the new idle test partly does. Evidence: `use_never_saves_a_session_that_is_being_ended` has no barrier. Belongs in: `.claude/rules/testing.md`.
