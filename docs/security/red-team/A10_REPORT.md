# Red-team A10 — independent attack report (WORK IN PROGRESS)

Commit: 163f3f1 (HEAD, worktree independent-attack-ac8583). Verified with `git rev-parse --short HEAD`.

Databases:
- SQLite (bundled with sqlx/libsqlite): sqlite3 CLI on host is 3.51.0; the linked library version is recorded by the PoC at runtime.
- PostgreSQL 17.11 (container axid-a10-pg, 127.0.0.1:32794).
- MySQL 8.4.13 (container axid-a10-my, 127.0.0.1:32795).

Env for all runs: CARGO_NET_OFFLINE=true REQUIRE_DB_TESTS=1, plus TEST_POSTGRES_URL / TEST_MYSQL_URL as given in the brief.

## What was read, and when
Read BEFORE any attack (allowed by brief): CLAUDE.md (auto-loaded), README.md, Cargo.toml, makefile, all of src/, examples/browser_app.rs + .js + .html, migrations/, tests/common/mod.rs only.
NOT read (per brief), not even after attacks: anything under docs/, tests/ (except tests/common), CHANGELOG.md, PR_DESCRIPTION.md, git history, GitHub.

## CLAUDE.md rules that shaped the attack
- "revoke_sessions ... A sign-in that finishes at the same moment can start a new session" (sign_in_manager rule) — tells me the library already concedes a race window; I test whether in-flight *renewals* (not fresh sign-ins) survive.
- "Delete tokens by token_hash. On MySQL, a condition on another column also locks live tokens, and deadlocks." + "A new token changes the primary key of its row, and MySQL then writes every index entry again ... security_tokens gets no other unique index." — points at revoke_tokens (deletes by user_id, not token_hash) racing a PK-changing renewal: H-A.
- "On MySQL, an UPDATE or DELETE that finds no row, or a range, locks the gap" / isolation assumptions — the stores assume REPEATABLE READ; I test READ COMMITTED as a host precondition.
- "Cookies work only through authenticate_with, which checks the origin before the session" and the rate-limit rules — frame promise-1 attacks via the real router.
- "A change that could take over the account needs a fresh proof (find_recently_authenticated_user)" and the 2FA rules — motivate the fresh-stolen-session enrollment takeover probe.

(Findings and per-attack results appended below as they complete.)

---

# VERDICT

- **Promise 1 — "a stolen session without the password cannot keep the owner from changing the password": BROKEN.** A thief holding only a *fresh* session cookie (no password) can enrol two-factor, which rotates the security stamp, kills every other session, forces the owner into a second factor only the thief holds, and blocks `change_password`. The owner cannot self-recover (a password reset leaves 2FA on). Confirmed on SQLite, PostgreSQL and MySQL. Finding **RT-A10-1 (High)**.
- **Promise 2 — "revoke_sessions ends every session ... returns an error only if the database fails": UPHELD within the tested scope.** Over SQLite (300 rounds, WAL), PostgreSQL (200 rounds × {repeatable read, read committed}) and MySQL (200 rounds × {REPEATABLE READ, READ COMMITTED}) of revoke racing an in-flight session renewal, **0 survivors and 0 spurious errors**. Controls confirm the harness detects survivors and that revocation of a quiescent session works.

---

# FINDINGS

## RT-A10-1 — Fresh stolen session enrols two-factor and takes over the account (Promise 1 broken)
- **Severity: High.** Confidence: High (runnable PoC, 3 databases). Leans toward Critical because the lockout is durable and the owner has no self-service recovery; held at High only because of the "fresh session" precondition.
- **Component:**
  - `src/services/identity/two_factor_manager.rs:399` `begin_enrollment` and `:447` `confirm_enrollment` — both gate only on `recent_session` (a session authenticated within `fresh_proof_secs`, default 300 s). Neither requires the password when two-factor is off.
  - Reference host wiring: `examples/browser_app.rs:402` `enroll`, `:421` `confirm_enrollment`, routes `:526`/`:527`. These handlers extract only the session cookie; there is no `confirm_password` / fresh-proof-with-factor gate in front of them.
- **Preconditions:** account has no two-factor yet (the default for new users); attacker holds a session token (cookie) that was authenticated within the last `fresh_proof_secs` (default 5 min). No password, no second factor. In the example, the attacker also fetches the CSRF token for their own cookie from `GET /me` and sends the request with the correct `Origin` (both fully under the attacker's control), so the CSRF and origin checks are no barrier to the cookie holder.
- **What the attacker can do / impact:** `POST /two-factor/enroll` (empty body) returns a TOTP secret; the attacker computes the first code and `POST /two-factor/confirm`s it. This enables two-factor, rotates `security_stamp` (ending every other session, including the owner's), and returns the recovery codes to the attacker. The owner can still enter the right password but every sign-in now returns `RequiresTwoFactor`, which only the thief can satisfy; `SignInManager::change_password` for a two-factor user needs a fresh proof *with the second factor*, which the owner cannot produce. A self-service password reset rotates the stamp but does **not** clear two-factor, so the owner stays locked out. Recovery needs an administrator (`disable_two_factor_without_proof`). This is full, durable account takeover from a stolen session, directly contradicting Promise 1.
- **Steps / evidence:** PoC `tests/redteam_takeover.rs`.
  - Command (SQLite, the example's backend):
    `CARGO_NET_OFFLINE=true cargo test --all-features --test redteam_takeover -- --nocapture --exact fresh_stolen_session_enrolls_2fa_and_locks_out_owner`
  - Output (deciding): `TAKEOVER CONFIRMED: thief enrolled 2FA from a fresh stolen session; owner locked out; password reset does not recover. thief_recovery_codes=10` and `CONTROL OK: unattacked fresh session changed the password`.
  - All three databases:
    `CARGO_NET_OFFLINE=true TEST_POSTGRES_URL=postgres://postgres:test@127.0.0.1:32794/postgres TEST_MYSQL_URL=mysql://root:test@127.0.0.1:32795/redteam_a10 REQUIRE_DB_TESTS=1 cargo test --all-features --test redteam_takeover -- --nocapture _takeover`
    → `[postgres] TAKEOVER CONFIRMED (recovery codes to thief = 10)`, `[mysql] TAKEOVER CONFIRMED (recovery codes to thief = 10)`.
- **Expected vs observed:** Expected (per Promise 1 and README line 632) — a stolen session without the password cannot stop the owner changing the password. Observed — it can, by enrolling 2FA, and additionally locks the owner out permanently.
- **Databases/features:** all three backends; feature `mfa` (+ `web` for the example). The underlying manager logic is backend-independent; the `confirm_authenticator` transaction (which is MySQL-order-sensitive) was exercised on MySQL too.
- **Normal host exposed?** Yes — the shipped reference host `examples/browser_app.rs` is exposed as wired.
- **Library defect or host responsibility?** Library/reference-example defect: the enrolment methods treat "recently authenticated" as sufficient to add a factor that can lock the owner out, and the example offers no password re-check before enrolment. CLAUDE.md states "A change that could take over the account needs a fresh proof"; enrolling an authenticator from a *stolen* fresh session is exactly such a change, yet it needs no password.
- **Suggested fix:** Require a password (and, when already enabled, the existing factor) for `begin_enrollment`/`confirm_enrollment`, i.e. use `find_recently_authenticated_user` plus an explicit password check rather than bare `recent_session`; and/or have the example gate `/two-factor/enroll` + `/two-factor/confirm` behind `confirm_password`. Consider making a self-service recovery path that can clear an unverified/attacker-set authenticator.

## RT-A10-2 — Thief can delay the owner's password change by revoking the owner's fresh sessions (Promise 1, availability)
- **Severity: Low–Medium (availability). Confidence: Medium (by code analysis; NOT exercised at HTTP level).**
- **Component:** `examples/browser_app.rs` routes `GET /sessions` (`:232` area) and `DELETE /sessions/{id}` (`:238`), neither rate-limited nor fresh-proof-gated; they act on the authenticated user's ID, so a thief authenticated via a stolen cookie can enumerate and revoke the owner's *newly created* sessions.
- **Impact:** A thief with any stolen session (freshness not required) can poll `/sessions` and `revoke_session_by_id` each new owner session, racing the owner's `change_password` (which spends real Argon2 time). This can repeatedly abort the owner's password change. It is probabilistic — the owner can eventually win a race, and for a non-2FA account a password reset (library feature, not in the example) rotates the stamp and evicts the thief — so it is not a durable lockout by itself. Combined with RT-A10-1 it becomes durable.
- **Not fully tested:** I did not build the full HTTP race harness; marked NOT TESTED at the HTTP layer.
- **Suggested fix:** rate-limit `/sessions` and `/sessions/{id}`; after a successful `change_password`, the stamp rotation already evicts the thief, so the main gap is letting the thief out-race the owner — consider a short exclusive window or requiring fresh proof to delete other sessions.

---

# PER-ATTACK RESULTS

## Attack 1 — revoke_sessions survivor race (Promise 2)
- **Hypothesis:** A session renewed concurrently with `revoke_sessions` (its `token_hash`/primary key moves mid-DELETE) survives revocation and still authenticates.
- **Refuted if:** after `revoke_sessions` returns, no token (old or renewed) for the overlapping session authenticates, across many overlapping rounds, with no spurious revoke errors; while controls prove the harness can see a survivor.
- **Competitor:** `SignInManager::confirm_password` (renews the session via `renew_session`, the same PK-move mechanic the hypotheses target). Overlap flag set when the competitor task had begun before the revoke.
- **Attempts per database:**
  - SQLite (file + WAL, busy_timeout 5000): **300 rounds, 300 overlaps → 0 survivors, 0 revoke errors.** sqlite linked version 3.54.1.
  - PostgreSQL 17.11: **200 rounds (repeatable read) + 200 rounds (read committed) → 0 survivors, 0 errors each.**
  - MySQL 8.4.13: **200 rounds (REPEATABLE READ) + 200 rounds (READ COMMITTED) → 0 survivors, 0 errors each.** Isolation set per-connection via `after_connect` (SESSION level), not globally.
- **Result:** Hypothesis NOT confirmed. Promise 2 upheld in scope.
- **Control run (shows the attack *could* have worked):** CONTROL A — four quiescent sessions created then revoked: all stop authenticating (`control_quiescent_ok=true`), proving revoke works and the check is meaningful. CONTROL B — a session created *after* revoke authenticates (`control_harness_sees_survivor=true`), proving the harness detects a survivor when one exists.
- PoC: `tests/redteam_revocation.rs`.

## Attack 2 — fresh stolen session → 2FA enrolment takeover (Promise 1)
- **Hypothesis:** A holder of a fresh session token but no password can enable two-factor and lock the owner out.
- **Refuted if:** `begin_enrollment`/`confirm_enrollment` demand the password, or the owner can still obtain a session / change the password afterwards.
- **Attempts per database:** SQLite 1 (full chain incl. reset-does-not-recover + control), PostgreSQL 1 (core), MySQL 1 (core). Deterministic, not a race — 1 run per DB is decisive.
- **Result:** CONFIRMED on all three (see RT-A10-1). Control: an unattacked fresh session changes the password successfully.

# STRONGEST ATTACK (exact repeat)
RT-A10-1, SQLite (the example's own backend). Running time: ~0.04 s test body (plus ~3 s first compile).
```
cd /Users/meccar/Projects/axum-identity/.claude/worktrees/independent-attack-ac8583
CARGO_NET_OFFLINE=true cargo test --all-features --test redteam_takeover -- \
  --nocapture --exact fresh_stolen_session_enrolls_2fa_and_locks_out_owner
```
Deciding output: `TAKEOVER CONFIRMED: thief enrolled 2FA from a fresh stolen session; owner locked out; password reset does not recover. thief_recovery_codes=10`.

Strongest Promise-2 attack (failed to find a survivor), MySQL both isolation levels, ~5.8 s:
```
CARGO_NET_OFFLINE=true TEST_MYSQL_URL=mysql://root:test@127.0.0.1:32795/redteam_a10 \
  REQUIRE_DB_TESTS=1 cargo test --all-features --test redteam_revocation \
  mysql_revocation_race -- --nocapture --exact
```

# HYPOTHESES NOT CONFIRMED
| Hypothesis | Why not confirmed |
| --- | --- |
| (Parent H-A) MySQL `revoke_tokens` misses a row whose PK moved during a concurrent renewal, under READ COMMITTED | 0 survivors over 200 REPEATABLE READ + 200 READ COMMITTED rounds with a PK-moving competitor (`confirm_password`). MySQL's semi-consistent read for DELETE under READ COMMITTED re-checks the moved row against the WHERE (user_id+purpose), which it still matches; under REPEATABLE READ the DELETE and renewal serialize (and `delete_tokens` retries deadlocks, bounded to 10). The fully-instrumented two-session `confirm_email_in_session` variant was NOT run deterministically — see NOT TESTED. |
| PostgreSQL survivor under READ COMMITTED (EvalPlanQual) or REPEATABLE READ | 0 survivors over 200+200 rounds. |
| SQLite revoke fails with SQLITE_BUSY or leaves a survivor (file DB + WAL, several connections, busy_timeout) | 0 survivors, 0 revoke errors over 300 rounds; WAL + busy_timeout=5000 absorbed contention. |
| Unbounded internal repetition DoS: `revoke_session_by_id` `loop` (session_store.rs:513) spins forever if a session keeps getting new tokens | Only `confirm_password`/`change_password`/2FA renew a `token_hash`, and all require the password or the second factor. A mere session thief cannot drive the loop, so it is not attacker-triggerable; at most a brief, self-inflicted spin during the owner's own concurrent calls. Low/Informational. |
| `delete_tokens` hides errors or retries forever | Bounded to `DELETE_ATTEMPTS=10` and only on deadlock codes (40001/40P01); otherwise returns the error. No infinite retry. |

# ATTACKS STOPPED (by what, rounds, databases)
| Attack | Stopped by | Rounds / DBs |
| --- | --- | --- |
| revoke vs renewal survivor | serialized writes (SQLite WAL), next-key/semi-consistent reads + bounded deadlock retry (PG/MySQL), security-stamp match in `LIVE` | SQLite 300; PG 200+200; MySQL 200+200 |
| non-fresh stolen session escalating to block password change | `recent_session` freshness gate on enrol/change-email; stamp rotation on a successful change evicts the thief | analysis + RT-A10-1 control |

# FALSE POSITIVES CHECKED
- Early MySQL "table doesn't exist" failures were a *harness* bug (my reset loop named the migrations table `_sqlx_migrations`; the real name is `_sqlx_identity_migrations`), not a product defect. Fixed; re-ran clean.
- RT-A10-1 "owner locked out" is not a stale-copy artifact: the owner re-reads via `authenticate` (fresh DB read) and still gets `RequiresTwoFactor`; control shows an unattacked fresh session changes the password.

# NOT TESTED
- Promise 2 with competitors other than session renewal: concurrent `confirm_email_in_session` with `asking != old token` (two sessions; parent H-A's widest window) and concurrent 2FA `complete_challenge` (challenge→session purpose flip) were analysed but NOT run as deterministic, lock-held instrumented races. `confirm_password` renewal is the same PK-move mechanic and showed 0/800 DB misses, but these specific paths are "NOT TESTED", not "passed".
- RT-A10-2 (session-revoking DoS) at the real HTTP layer with the Argon2 default hasher and human-paced timing: NOT TESTED (analysis only).
- The full browser-example router over HTTP (cookies/CSRF/origin end to end): NOT driven; RT-A10-1 was proven at the manager layer that the handlers call directly, and the handler gating was confirmed by reading `examples/browser_app.rs`.
- bcrypt feature path, custom `RateLimiter`/`SecretProtector`/store implementations, proxy/`X-Forwarded-For` spoofing: NOT TESTED.

# TEST-SUITE GAPS (observed from src only; tests/ not read per brief)
- No negative test appears to assert that enrolling two-factor requires the password (RT-A10-1). CLAUDE.md requires "a negative test (wrong, expired, reused, locked)" for new security behaviour; a "stolen fresh session cannot enrol 2FA" case is the missing one.
- A revoke-vs-renewal/confirm survivor race with isolation levels other than the server default would harden Promise 2; my `tests/redteam_revocation.rs` is a template for it.

# FILES (all under the worktree, uncommitted)
- `/Users/meccar/Projects/axum-identity/.claude/worktrees/independent-attack-ac8583/REDTEAM_A10_REPORT.md`
- `/Users/meccar/Projects/axum-identity/.claude/worktrees/independent-attack-ac8583/tests/redteam_takeover.rs`
- `/Users/meccar/Projects/axum-identity/.claude/worktrees/independent-attack-ac8583/tests/redteam_revocation.rs`

---

# PARENT INDEPENDENT VERIFICATION (re-run by the orchestrating session)

The orchestrator re-ran the subagent's strongest attacks from a clean build and added one
proof the subagent left as NOT TESTED: the takeover driven through the **real shipped HTTP
router** (`examples/browser_app.rs::app`) with cookie + CSRF + Origin end to end.

## Re-run of RT-A10-1 (manager layer), all three databases
```
CARGO_NET_OFFLINE=true \
TEST_POSTGRES_URL=postgres://postgres:test@127.0.0.1:32794/postgres \
TEST_MYSQL_URL=mysql://root:test@127.0.0.1:32795/redteam_a10 REQUIRE_DB_TESTS=1 \
cargo test --all-features --test redteam_takeover -- --nocapture --test-threads=1
```
Output: `test fresh_stolen_session_enrolls_2fa_and_locks_out_owner ... TAKEOVER CONFIRMED ...`,
`[postgres] TAKEOVER CONFIRMED`, `[mysql] TAKEOVER CONFIRMED`, `CONTROL OK`. **3 passed; 0 failed.**
Reproduced independently on SQLite, PostgreSQL 17.11 and MySQL 8.4.13.

## NEW — RT-A10-1 at the real HTTP layer (closes the subagent's biggest NOT TESTED)
PoC: `tests/redteam_http_takeover.rs`. It builds the example's own router via `#[path]` include,
drives it with `tower::ServiceExt::oneshot`, and acts as an attacker holding only the owner's
`session=` cookie captured from a real `POST /login` (never the password):
1. `GET /me` with the stolen cookie → returns the thief's CSRF token and `two_factor:false`.
2. `POST /two-factor/enroll` (cookie + CSRF + same-origin) → **200**, returns the TOTP secret.
3. `POST /two-factor/confirm` with a code computed from that secret → **200**, returns the 10
   recovery codes to the thief.
4. The owner's original cookie is now dead: `GET /me` → **401** (security stamp rotated).
5. The owner signs in again with the correct password: `POST /login` → **202 ACCEPTED** (forced
   into a second factor only the thief holds).

```
CARGO_NET_OFFLINE=true cargo test --all-features --test redteam_http_takeover -- --nocapture
```
Output: `HTTP TAKEOVER CONFIRMED: thief enrolled 2FA via /two-factor/enroll + /confirm holding only
the cookie; owner's session killed; owner re-login now blocked on a second factor only the thief
holds. recovery_codes_to_thief=10` and `CONTROL OK: on a clean app the owner's fresh cookie changes
the password over HTTP`. **1 passed; 0 failed.** Running time ~1.9 s (after ~4 s compile).

This proves the finding against the shipped reference host as wired, not only the manager API: the
origin check and the (cookie-derived) CSRF token are no barrier to the cookie holder, exactly as the
subagent reasoned. The owner account had **no two-factor** before the attack.

## Re-run of Promise 2 race, all three databases
```
CARGO_NET_OFFLINE=true \
TEST_POSTGRES_URL=postgres://postgres:test@127.0.0.1:32794/postgres \
TEST_MYSQL_URL=mysql://root:test@127.0.0.1:32795/redteam_a10 REQUIRE_DB_TESTS=1 \
cargo test --all-features --test redteam_revocation -- --nocapture --test-threads=1
```
Output (all with `survivors=0 revoke_errors=0`, controls true):
`[sqlite-wal] rounds=300 overlaps=300`, `[postgres-repeatable read] rounds=200`,
`[postgres-read committed] rounds=200`, `[mysql-REPEATABLE READ] rounds=200`,
`[mysql-READ COMMITTED] rounds=200`. **Promise 2 upheld within tested scope**, reproduced.

## Parent verdict
- Promise 1: **BROKEN** — independently reproduced at the manager layer on all three DBs *and* at
  the real HTTP layer on SQLite. Severity **High** (see comparison below; ≥ Medium either way, so it
  blocks release per this exercise's rubric).
- Promise 2: **UPHELD** within the tested scope (session-renewal competitor); the email-change /
  challenge-completion competitors remain NOT TESTED as deterministic lock-held races.
- The subagent changed no existing file; HEAD still `163f3f1`. Added PoC `tests/redteam_http_takeover.rs`
  (uncommitted) is the parent's.

---

# COMPARISON WITH PRIOR DOCUMENTATION (read ONLY after the attacks above were complete)

Read after all attacks, by the orchestrating session, to compare — it does not change anything above:
`docs/security-model.md`, `docs/mfa-design.md`, `docs/session-security-design.md`,
`docs/PRODUCTION_RELEASE_DECISION.md`, `docs/security/red-team/{RED_TEAM_REPORT,REMEDIATION_LOG,BASELINE}.md`.
The prior red-team (27 Dec 2026) reports **0 critical / high / medium open**, verdict "pre-release candidate".

## Promise 2 — matches the prior work
The prior exercise ran the same class of race: "Sign out everywhere, password change, lockout against
running renewals — 300 each: 0 survivors" (`RED_TEAM_REPORT.md:177`), and fixed the one real survivor
bug there was (RT-301/SEC-19: on MySQL a dropped request left a transaction open on which revoked
sessions kept working — `transaction.rs`, now `close_on_drop`). Our 0/1100 survivors across three DBs
and two isolation levels is consistent. Parent hypothesis H-A (a PK-moved row missed by `revoke_tokens`)
is **not** a new defect. Still NOT TESTED by anyone as a deterministic lock-held race: the
`confirm_email_in_session` two-session variant and 2FA challenge→session completion vs revoke.

## Promise 1 / RT-A10-1 — partially anticipated as a MECHANISM, but its lockout consequence is undocumented, and the design's justification is false
The design **explicitly concedes the enrollment mechanism**:
- `mfa-design.md:8` invariant: "A stolen session alone cannot enrol, replace or remove an authenticator,
  **unless its last proof with a password is at most 5 minutes old.**" A freshly-stolen session is
  exactly that case.
- `mfa-design.md:32`: "**The attacker must know the password first.** That is exactly the case
  two-factor exists for."

That justification is **wrong for this path**, and this attack is the counterexample: a thief needs only
a *fresh session cookie*, never the password. A fresh cookie carries a ≤5-minute password proof that the
owner, not the thief, produced — and stolen sessions are the explicit threat model of the whole browser
example. So "must know the password first" does not hold for first-time enrollment.

What is **not** documented or accepted anywhere:
- The threat table (`security-model.md:71–73`) only lists attackers who **already know the password**
  (shut the owner out with a new password; disable/replace an authenticator) — all gated by a fresh proof
  *with the second factor*. It has no row for "a stolen session of an account with **no** two-factor
  enrolls two-factor and locks the owner out."
- The "price" paragraph (`mfa-design.md:87`) discusses lockout only for "someone who knows the password".
- The nearest prior finding, **RT-204** (`REMEDIATION_LOG.md:37`, fixed, rated Low), is a *different*
  issue: a *pending* enrollment **surviving** `revoke_sessions`/a new password. It was closed by binding
  the pending secret to session-id+stamp. RT-A10-1 does not rely on surviving revocation — the thief
  *completes* enrollment immediately in the fresh stolen session, which the design permits.

So RT-A10-1 escalates an accepted **transient** 5-minute risk (within 5 min a fresh stolen session can do
sensitive things, then the window closes and the owner recovers) into a **durable** account takeover:
enrolling 2FA keeps the owner permanently unable to change the password (needs a code), and a
self-service password reset leaves 2FA on, so recovery needs an administrator
(`disable_two_factor_without_proof`). That durable-lockout consequence is the novel part and is not
accounted for in the prior docs or red-team.

## Severity, reconciled
Prior docs would likely file the *mechanism* as accepted/Low (per invariant 8). But measured against the
promise as stated — "a stolen session without the password cannot keep the owner from changing the
password" — the promise is **broken**, with durable lockout and no self-service recovery. We keep
**High** (leaning Critical; held off Critical only by the "fresh session, no prior 2FA" precondition).
It is ≥ Medium on any reading, so under this exercise's rubric it **blocks the release** and warrants the
owner's decision, regardless of whether the behaviour is deemed "intended". Minimum remediation to honour
the promise: require a password (not merely a recent session) before first-time `begin_enrollment`/
`confirm_enrollment`, and/or gate the example's `/two-factor/enroll` + `/confirm` behind `confirm_password`;
and offer a self-service path that clears an attacker-set, never-used authenticator.

## RT-A10-2 (availability) vs docs
The report's RT-720 (`security-model.md:105`) already states: "By user ID, a thief with a stolen session
can use up the owner's password changes until that session is ended." Our RT-A10-2 is the session-eviction
variant of the same theme (unrated DELETE/GET `/sessions` in the example), still NOT TESTED at HTTP level.
