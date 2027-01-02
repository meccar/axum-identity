# Red-team: repeated attack on the corrected external-logins tree (RT-T09-10 to RT-T09-19)

**Above Low: one High finding (NEW-11, informed) and one Medium (NEW-13, blind).** Everything else held or is Low/Informational.

Commit attacked: `a386baa` (merge tree). My copy: `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-4` (code + logs kept, `target/` deleted). Harness cut from the README by script, same method as before. Built and run on SQLite, PostgreSQL 17, MySQL 8.4, with and without `mfa`. Every run exit 0; all leftover numbers are identical across the three databases unless noted.

## Method recap
Pausing sweeps (`until` a future, run the other side whole, both directions), not random races. 22 base actions (`ACTIONS`) plus `forgot`/`move+forgot`. Each sweep walks wait k=1.. until two interleavings in a row finish early, and every 20th round replays the whole action list after the dust settles ("later:"). Each sweep has a matching control with one protection removed; **every control printed `noticed=true`**, so each sweep is shown able to find a leftover. Recoveries modelled exactly from the README: `Reset` (reset-by-mail then `remove_logins(None)`), `GiveBack` (step1 `set_email`, step2 `remove_every_way_in` with "reload and call again" on error, step3 reset to the stored address), `TakeOver`, `Unlink`. Extra controls `GiveBackRedo` (redo from step 1 on every retry) and `GiveBackSwapped` (empty first, restore address last with the concurrency-stamp retry) model the two fixes I propose.

---

## Findings

### NEW-11 (informed) — High. "Giving an account back" hands the account back to the attacker via the address
- **Where:** README "External logins" -> "Giving an account back" (steps 1-3), against `remove_every_way_in` + `set_email`. Library/documentation defect.
- **Preconditions:** attacker already fully compromised the account (knows the password / holds a session) and has changed the email to their own — the exact situation the recovery exists to undo. No error is needed.
- **What happens:** the documented order restores the address in step 1, but the attacker's address change lands *after* step 1 (between the two admin requests, or in the "reload and call again" retry of step 2). Step 2 (`remove_every_way_in`) never touches the email; the "after an error, load the user and call it again" advice re-loads and so never re-checks the address. Step 3 then sends the password reset "to the address" — now the attacker's. The attacker clicks it, sets a password and signs in.
- **Evidence (RUN):** `cargo test --features sqlite,postgres,mysql,mfa --test redteam_<db> sweep_give_back p17` . `sweep sqlx_{sqlite,postgres,mysql} GiveBack tfa=false/true`: `change_email`, `confirm_email_change`, `return+move-address` each leave `THE THIEF'S ADDRESS` (4 per direction, ~970/1500 rounds). `P17 README, thief returns after step 1 ... the reset of step 3 goes to ...@evil.example; thief signs in with it=true` on all three DBs; `P17 two-requests ... first error None ... thief signs in with it=true` (silent, no concurrency conflict). Controls: `GiveBackSwapped` and `GiveBackRedo` give `leftovers={}` for the address on all three DBs — so the order is the whole cause.
- **Normal host exposed:** yes, any host that follows the README literally.
- **Fix:** empty the account first, then restore the address last under the concurrency stamp (my `GiveBackSwapped`), or redo step 1 on every retry (`GiveBackRedo`); and never send step 3 before the address is re-verified. Update the README and add a contract test that runs the *whole* three-step procedure (the current `a_change_during_the_recovery_is_not_confirmed` models give-back as `remove_every_way_in` alone, without step 1/step 3 — that is the test gap).

### NEW-12 (blind) — Medium. `remove_logins(Some(login))` silently no-ops when the display name differs
- **Where:** README `remove_logins`, whole-struct comparison `*only == login` (display name included). Library API footgun.
- **Preconditions:** the stored `UserLogin.display_name` differs from what the host passes (natural: `link` stores display = provider, but a host that stored "Google"/"My Provider", or reconstructs the login from provider+key, differs).
- **What happens:** no stored login equals the mismatched `only`, the loop removes nothing, updates the stamp, finds nothing matching `only`, and returns `Ok(())`. The unlink the user asked for silently did not happen; the login still signs them/the attacker in.
- **Evidence (RUN):** `P19 stored display name "My Provider": remove_logins says Ok(()), login still enters=true` on SQLite, PostgreSQL, MySQL; control `"idp"` (matching) removes it (`login still enters=false`).
- **Normal host exposed:** a host that reconstructs the login or sets its own display name, yes. If it passes the exact object from `get_logins`, no.
- **Fix:** compare logins by identity (provider + key), not the whole struct, or document that `only` must be the object from `get_logins`.

### NEW-13 (blind) — Medium/Low. A stored service token written during recovery survives it
- **Where:** `remove_logins(None)` (reached by `Reset`, `GiveBack`, `remove_every_way_in`). It calls `remove_tokens` once, then re-checks only logins, not tokens.
- **What happens:** the attacker's still-live session writes a token (`set_token`) after `remove_tokens` has run but before the final login re-check; the loop exits on logins and the token persists past full recovery.
- **Evidence (RUN):** `set_token around recovery -> new stored token: 2` in `sweep ... Reset`, `GiveBack`, `TakeOver`, `Unlink`, `GiveBackRedo` on all three DBs (~2 per 1000-1500 rounds).
- **Impact:** an attacker keeps a stored third-party access/refresh token after the account is recovered. Depends on the host storing such tokens via `tokens`. Library defect.
- **Fix:** re-read and clear tokens after the final security-stamp update, as the loop already does for logins.

### NEW-14 (blind) — Low/Medium. `take_over_unconfirmed` is not idempotent after a crash between confirm and link
- **Where:** `take_over_unconfirmed`: `confirm_email_without_proof` then `add_login`.
- **What happens:** if the process dies between the two, the email is confirmed but the account is empty and has no login. The README's "after an error, call it again" now fails forever: `take_over_unconfirmed` refuses a confirmed account (`"sign in to the account first, then link"`). The account is left confirmed-but-empty.
- **Evidence (RUN):** `P8 take-over ... then {"confirmed=true retry=sign in to the account first, then link owner enters=false squatter=false": ...}` on all three DBs. The owner is still recoverable: `"after a reset by mail, linked=true": 2` — a reset-by-mail then `link` works. So not a lockout, but the documented recovery advice is wrong for this crash point.
- **Fix:** add the login before (or atomically with) confirming the address, or document the reset-by-mail recovery for this specific crash.

---

## Verdicts: RT-T09-10 to RT-T09-19
(IDs per my earlier report's NEW-1..10 = RT-T09-10..19, cross-checked against the contract-test comments in `tests/contract/external_logins.rs` and `limits.rs`; the merge tree's REMEDIATION_LOG only documents RT-T09-1..9, so the 10..19 meanings are taken from those test comments.)

| ID | Meaning (from test comments) | Verdict |
| --- | --- | --- |
| RT-T09-10 | owner confirms a squatter's account by clicking | **Held** (documented; P5/P7/P10 — `take_over` refuses confirmed accounts, password stays, all DBs) |
| RT-T09-11 | recovery vs. provider+code sign-in; naive 2FA | **Held as documented.** The `provider-naive` control still leaks a session (re-looking-up the user) — the known footgun; README says "pass exactly this user" |
| RT-T09-12 / -14 | admin recovery when the thief knew the password | **Held for password/2FA/logins/sessions/old token** (0 leftovers in ~1000-1500-round `GiveBack` sweeps on all DBs) **except the address** -> NEW-11 |
| RT-T09-13 | (link gating / ungated link) | **Held**; `link` requires `confirm_password`; ungated `careless-link` is caught by the session re-check |
| RT-T09-15 | reset-by-mail keeps 2-factor on | **Held, documentation** (P2-6 Reset: `two-factor=true` stays; README says only `remove_every_way_in` helps) |
| RT-T09-16 | null ID in every manager/store method | **Held** (P14, 43 calls: all match the unknown-ID control; `update_if_unchanged` now *errs* on null — a stronger guard, not weaker; same on all DBs) |
| RT-T09-17 | a change during recovery is never confirmed | **Incomplete.** Held for the individual methods (`take_over`/`remove_every_way_in` refuse/restore), but the documented three-step "Giving an account back" procedure is still exploitable -> NEW-11 |
| RT-T09-18 | `set_email` with same address unconfirms, then take-over empties owner | **Held** (P16: re-saving the same address does NOT unconfirm — `accepted=true` only because I forced it; P18: step 1 refuses when the address is taken, all DBs) |
| RT-T09-19 | identity already linked is an answer, not an error | **Held** (P4: link twice -> `Ok(true/false)`, no login lost, foreign key not stolen, unconfirmed user cannot link; all DBs) |

## Hypotheses not confirmed
| Hypothesis | Why not |
| --- | --- |
| Two concurrent `take_over_unconfirmed` create two logins / steal another's key | `P10 two take-overs at once, 60 rounds: wrong=0` on all DBs; foreign key case refuses `"sign in to the account first"` |
| A password/address set in the gap is mistaken for an empty/proved account | `P7 ... says Ok although something is left in 0 of N` for Reset/GiveBack/TakeOver, add_password and set_email; refused otherwise. All DBs |
| `remove_logins(Some)` loop can be kept spinning by relinking | Only same-key logins match; unrelated new logins (`provider+link`) survive **by design** (`Some` targets one login) — not a vuln beyond the attacker already knowing the password |
| Null/odd keys behave differently per DB | `P9`: 15 methods, 9 odd inputs — identical answers on all three DBs, session stays live, keys unchanged |

## Attacks stopped / controls (all three DBs, each printed `noticed=true`)
`OnlyReset`, `NoLastStamp`, `NoSecondLook`, `GiveBackNoLogins`, `ConfirmOnly`, `OnlyRemoveLogin`, `Reset+provider-naive` — each removes one protection and the sweep finds the expected leftover, proving the sweeps are not vacuous. Crash sweeps (`P8`) and trigger-abort sweeps (`P13`, SQLite/PG/MySQL triggers) showed the README's "call it again" repaired everything except the points in NEW-11 and NEW-14.

## False positives caught in my own harness
- Unlink "a new login" leftover is **not** a finding: it needs the attacker's own password to `link`; excluded from the verdicts.
- `P16 accepted=true` only because my harness forced a same-address save through the manager; the normal path (RT-T09-18) refuses. Not a finding.

## Test-suite gaps
- `a_change_during_the_recovery_is_not_confirmed` models give-back as `remove_every_way_in` alone — it omits README step 1 (`set_email`) and step 3 (reset), so it never exercises the address race of NEW-11. Add a test over the whole documented procedure.
- No contract test removes a token during `remove_logins` (NEW-13) or crashes `take_over_unconfirmed` between confirm and link (NEW-14).
- No test for `remove_logins(Some)` with a mismatched display name (NEW-12).

## How to run
From `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-4`, offline, `CARGO_BUILD_JOBS=4`, target in-copy:
`cargo test --no-default-features --features sqlite,postgres,mysql,mfa --test redteam_sqlite -- --nocapture --test-threads=4` (SQLite ~2.5 min sweeps); servers via `DOCKER_CONTEXT=orbstack scripts/with-databases.sh ./redteam_servers.sh` (one pair, PG ~8 min, MySQL ~15 min). Logs: `redteam_{sqlite_points,sqlite_sweeps,sqlite_2,postgres,mysql}.log`. Harness: `tests/redteam_shared/{redteam_attacks,redteam_points,redteam_readme}.rs`.

## Housekeeping
Repo untouched (the `M`/`??` files in git status predate this agent; all under `docs/` and `.claude/`). `target/` deleted. No `axum-identity-test-*` container of mine remains (`discourse-check-test` is not mine and was left alone). I did not open anything about past findings until Part 2; the RT-T09 mapping was taken from the merge tree's own test comments and REMEDIATION_LOG.

## Proposed lessons
- **Attack documented *procedures*, not just methods.** The per-method fix (RT-T09-17) held, yet the multi-step README recipe that calls those methods in order was exploitable (NEW-11). A contract test should replay the exact steps a host is told to run. (for `.claude/rules/testing.md`)
- **A cleanup loop that re-checks one resource must re-check all of them.** `remove_logins` re-reads logins after the stamp update but not tokens, so a concurrently-written token survives (NEW-13). When closing a race, re-verify every resource the operation is supposed to clear. (for `.claude/rules/security.md`)
- **Whole-struct equality on an entity is a silent-no-op hazard.** Comparing a reconstructed value by all fields (display name included) made a revocation return `Ok` while doing nothing (NEW-12). Prefer identity-key comparison for "remove this one" APIs. (for `.claude/rules/rust.md`)
