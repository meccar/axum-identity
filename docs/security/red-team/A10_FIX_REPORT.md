# Red-team of the RT-A10-1 fix — independent attack report

**Tested commit:** `cb627eaecf91d41ba79c1686832ea8eb18cafba8` ("fix(security): ask for the
password before a change that can take over the account"), checked out detached in worktree
`musing-chandrasekhar-167791`. Confirmed with `git rev-parse HEAD`. This commit is on the
local, unpushed `develop`; it is **not** in `master`/`HEAD` of the repo (verified:
`git merge-base --is-ancestor cb627ea <master-HEAD>` → not an ancestor).

I did not read the fix author's reasoning for trust, but I did read their code, their tests and
the prior documents, and then attacked the behaviour myself. **An AI review is not a substitute
for a review by an outside person; nothing here claims to be one.**

## What the fix changes (read, not trusted)

`begin_enrollment`, `change_email` and `generate_email_change_token` gained a `password`
parameter. All three now route through one new helper,
`SignInManager::require_proof_and_password(session, password, second_factor)`
(`src/services/identity/sign_in_manager.rs`), which:

1. loads the session and requires it to be recently authenticated (`recent_session`);
2. with `second_factor = true` (email changes) also requires a fresh proof that includes the
   second factor for a 2FA user (`require_fresh_proof`);
3. compares the password with `check_password_of`, which counts the attempt in the session
   **before** the compare (`count_session_attempt`, limit `MAX_SESSION_ATTEMPTS = 5`) and ends
   the session on the fifth wrong one; a right password gives the attempt back
   (`uncount_session_attempt`). An account with no `password_hash` returns `PasswordMismatch`.

`begin_enrollment` passes `second_factor = false` because it checks the old device's code
itself just after. `confirm_enrollment`, `disable`, `regenerate_recovery_codes` and
`confirm_identity` are unchanged (they already take a code or a password). The browser example
was updated to send the password to `/two-factor/enroll` and `/email/change`.

## Environment

| | |
| --- | --- |
| Host | macOS (Darwin 25.5.0), 8 cores, 16 GiB |
| Toolchain | rustc 1.100.1; `CARGO_NET_OFFLINE=true`, no downloads |
| SQLite | `libsqlite3-sys` 0.40.0 (bundled), WAL, `synchronous=OFF`, as the test harness builds it |
| PostgreSQL | 17.11 in Docker (`scripts/with-databases.sh`), container removed after |
| MySQL | 8.4.13 in Docker, container removed after |
| Hasher | `FastHasher` (Argon2id, weak params) from `tests/common`, as the suite uses; a `Counting` wrapper counts real password compares and can add latency to widen windows |

All three servers were real and running; no `NOT RUN` lines appeared in any backend run reported
below (checked). Each proof of concept is a test in `tests/rt/` (uncommitted), wired into
`tests/rt_{sqlite,postgres,mysql}.rs`. The browser example is `#[path]`-included per backend so
the attacks hit the shipped router. Every attack asserts the defence holds, and prints a
`RESULT` line; each has a **control** that would succeed if the defence were missing.

---

## Question 1 — a stolen, recently-signed-in session, no password

**Verdict: HELD** on SQLite, PostgreSQL and MySQL. Every takeover path RT-A10-1 opened is now
refused without the current password, and nothing I tried widened the five-guess session limit,
raced it open, or slipped past the 5-minute edge.

### Attacks and results (per database, identical outcome on all three unless noted)

**A1 — no-password sweep.** For each of 13 guesses (empty, spaces, the right password with
trailing/leading junk, a NUL, the stored hash itself, a 70 KB string, the user name, the email)
against 7 methods (`begin_enrollment`, `change_email`, `generate_email_change_token`,
`confirm_password`, `change_password`, `confirm_enrollment`, `begin_enrollment`+code), each in a
fresh stolen session: **91 calls, 0 accepted, account unchanged** on each DB.
Control: with the real password, all three takeover methods are accepted.

**A2 — the original RT-A10-1 chain, both halves** (enrol 2FA → lock owner out; move email →
reset password): **0 of 2 taken** on each DB. The owner still signs in (`Success`), the address
does not move.

**A3 — guesses per session** (how many password compares one stolen session buys), 25 sessions ×
30 parallel requests spread across all 5 password methods, in three modes:
*parallel*, *dropped* (requests cancelled at random points mid-hash), *busy* (hashing queue
capped at 1+1). **Most compares ever charged to one session ≤ 5** in every mode on every DB;
`access_failed_count` stays 0 (no sign-in lockout is touched — correct, strangers must not be
able to lock the owner). Dropped/cancelled requests do **not** leak extra compares past 5.

**A4 — owner gives attempts back.** Owner calls `begin_enrollment` with the *right* password in
the same session while the thief guesses wrong in parallel (40 rounds). The uncount-on-success
never lifts the thief above **5** wrong guesses answered per session.

**A5 — the 5-minute edge and clock skew.** At proof ages −3600…+3600 s, the thief's wrong
password gives `PasswordMismatch` inside the window and `ProofRequired` at/after 301 s; the right
password never succeeds outside the window. A hasher made to take 2.5 s so the 300 s limit lapses
mid-call does **not** let a wrong password through.

**A6 — accounts without a password.** All 5 library methods refuse (`PasswordMismatch`/`false`)
on a passwordless account. **Host-responsibility note (not a library defect):**
`find_recently_authenticated_user` passes for a stolen fresh session, so a host that wires a
"set a password" route behind it (as the README once suggested for `set_user_name`/`set_email`)
lets a thief **add** a password and then enrol 2FA — confirmed end to end. The fix's own README
and the method doc now warn against exactly this and say to take the password for
takeover-class writes; `add_password` itself refuses when a password already exists
(`ConcurrencyFailure`). A session straight from `create_session` (no recorded proof, the
external-login shape) does **not** pass the gate.

**A7 — 2FA on, thief has a fresh session but no password and no device.** Five wrong codes to
`disable`/`regenerate_recovery_codes` from the stolen session **pause the owner's authenticator
15 minutes** (the owner's right code then returns `Paused`). This is the **already-accepted
RT-601** ("someone who knows the password can pause the authenticator") — here reachable by a
*session* thief without the password, but it is a nuisance, not takeover: the owner's **recovery
code still works** (confirmed), the stolen session cannot disable/replace the factor, and a
second pause needs a fresh proof again. Severity **Low**, pre-existing, documented.

**A8 — thief races the owner's enrolment.** Owner begins enrolment (right password) in a shared
session; thief fires wrong confirmations and no-password `begin_enrollment`s at the last step
(60 rounds). **Thief accepted: 0** on every DB. The stored `two_factor_enabled` always matches
the owner's own answer; a wrong confirmation only spends a session attempt.

**A9 — sweep with 2FA already on**, thief also holds the code it saw at sign-in. 14 calls across
`disable`, `regenerate_recovery_codes`, `begin_enrollment`+recovery, `change_password`,
`change_email`, from both a stale stolen session and a fresh one: **0 accepted**, a reused code
never works twice, a wrong password never spends a recovery code (10 → 9 only from the one real
use). Control: password + real code accepted.

---

## Question 3 — RT-A10-2 in the browser example (tested first, it is the never-tested one)

**Verdict: REPRODUCED (confirmed), severity Low-to-Medium (availability/nuisance).** Driven
through the shipped `examples/browser_app.rs` router over HTTP (`tower::oneshot`, real cookie +
CSRF + `Origin`), on SQLite, PostgreSQL and MySQL.

**C1.** A thief holding one stolen session cookie lists `/sessions` and `DELETE`s every session
of the owner that is not its own. Over 40 rounds of the owner signing in from fresh addresses:
**40/40 of the owner's new sessions ended by the thief; no owner session survived a single
step; the thief stayed authenticated.** No password, no fresh proof, no rate limit is required —
the thief fetches its own CSRF token from `/me` and sends the correct `Origin`, both under its
control.

**C2.** `GET /sessions` and `DELETE /sessions/{id}` have **no rate limit and no fresh-proof
gate**: 600 DELETEs, **0** throttled, on each DB.

**How long it lasts / what stops it.** It lasts as long as the thief's stolen cookie is valid —
by default the session lifetime (8 h, or 14 days if "stay signed in") — or until the owner runs
**one** successful `change_password`. That rotates `security_stamp` and evicts the thief: after
the owner's password change, the thief's `/me` returns **401** on every DB (confirmed, C1 remedy).
The thief cannot prevent that one change, because `change_password` only needs the owner's current
password and the owner's request carries its own cookie; so the attack is a **time-bounded
nuisance, not a durable lockout**. It became durable only when chained with RT-A10-1, which this
commit closes. This matches the prior docs' RT-720 ("a thief with a stolen session can use up the
owner's password changes until that session is ended"); the eviction route (unlimited
`/sessions` + `DELETE`) in the example is the untested piece, now exercised.

Remediation for a host (not the library): rate-limit `/sessions` and `/sessions/{id}`, and/or
require a fresh proof to delete a session other than the caller's own.

---

## Question 2 — can a session survive `revoke_sessions` under a race?

**Verdict: HELD under every supported (default-isolation) configuration — with one bounded
exception found under *non-default* MySQL `READ COMMITTED`.** No in-flight renewal, password
change, email change, two-factor change, or sign-in completion left a session that survived
`revoke_sessions`, across SQLite (WAL), PostgreSQL and MySQL at the server default and one
alternate isolation level each. The only non-control "survivors" in the broad runs are concurrent
**fresh sign-ins**, which are the documented new-session case and require the password (and code).
The one real survivor is a `confirm_email_change` in a *second* session racing `revoke_sessions`
under MySQL `READ COMMITTED` — not MySQL's default, and not reachable by a password-less thief.

### Method
12 competitors share one harness (`tests/rt/q2.rs`), each raced against `revoke_sessions`:
`confirm_password`, `change_password`, `change_email`, `generate+confirm_email_change` in the
same session and in a second session, `begin+confirm_enrollment` (2FA on), 2FA change-device,
2FA turn-off, `confirm_identity`, 2FA `complete_sign_in`, a plain `password_sign_in`, and a whole
2FA sign-in. A survivor = after `revoke_sessions` returns `Ok`, any held/returned token still
authenticates **or** `list_sessions` is non-empty. Isolation levels: SQLite WAL; PostgreSQL
`read committed` (default) and `repeatable read`; MySQL `repeatable read` (default) and
`read committed`.

### Runs (150 rounds per competitor per level unless noted; all `revoke_errors = 0`)
- **B1 lucky races, B3 dropped-request races:** 0 survivors for every competitor **except**
  `password_sign_in` and the whole 2FA sign-in (e.g. SQLite 32 and 39; PostgreSQL 81 and 50;
  MySQL 23 and 33 of 150) — these are **new logins completing beside the revoke**, exactly the
  documented "a sign-in that finishes at the same moment can start a new session; if the password
  may be known to someone else, change it instead." They need the password (and a code for 2FA),
  do not revive a revoked session, and are killed by the stamp rotation that `change_password`
  performs. Not a `revoke_sessions` defect.
- **B2 control (naïve revoke = read the token hashes, then delete one by one):** 17–72 survivors
  per 150 rounds for every data-changing competitor, on all three databases. This proves the
  harness *does* detect a surviving session when one exists; the real `revoke_sessions` (delete by
  predicate) produced none.
- **B4 deterministic held-lock races** (a blocker holds the user row or a session row `FOR UPDATE`
  so the request and the revoke collide in the middle of their transactions; both orderings, every
  row): 0 real survivors for every competitor; the naïve-revoke control in the same test shows
  survivors. (SQLite skipped — no row locks.)
- **B5 scan-overtake** (a held lock parks `revoke_sessions`' delete at one session while a later
  session renews via `confirm_password`): 20/20 renews, **0 survivors**, 0 revoke errors, and the
  renewed token does **not** work after the revoke.
- **PostgreSQL `repeatable read` (non-default):** many requests fail with `40001`
  "could not serialize access due to concurrent delete" — the request **fails closed**
  (SURVIVORS=0), the documented RT-312 effect. No survivor.

### The one real survivor — B6, MySQL `READ COMMITTED` only
Focused probe of `confirm_email_change` in a *second* session (the token asked for in session A,
confirmed in session B) raced with `revoke_sessions`, deterministic with held locks:

| Level | cases | usable survivors |
| --- | --- | --- |
| MySQL `READ COMMITTED` (non-default) | 1440 | **4** |
| MySQL `REPEATABLE READ` (default) | 1440 | 0 |
| PostgreSQL `read committed` (default) | 288 | 0 |
| PostgreSQL `repeatable read` | 288 | 0 |
| SQLite WAL | 800 | 0 |

Each MySQL survivor: `confirm_ok=true`, the **email actually moved**, the surviving session
**authenticates**, and `revoke_sessions` still returned `Ok`. It **self-heals**: a second
`revoke_sessions` deletes it (`left_after_second=0`, the token stops working). All four were the
`revoke-first` ordering with a held session-row lock.

**Mechanism.** `revoke_sessions` → `revoke_tokens(user_id, Session)` deletes
`WHERE user_id = ? AND purpose = 'session'` — a **bulk predicate, not by `token_hash`**.
`confirm_email_in_session`'s `keep_session` **changes the row's primary key** (`token_hash`) and
its security stamp. Under MySQL `READ COMMITTED`, the DELETE's secondary-index (`ix_…_user_id`)
scan can miss a row whose PK moves mid-scan, so the freshly-confirmed session escapes while the
DELETE still reports rows deleted. Under the default `REPEATABLE READ`, next-key locking plus the
bounded deadlock-retry in `delete_tokens` serialize the two, and nothing escapes. This is exactly
the hazard CLAUDE.md names ("Delete tokens by `token_hash`… a condition on another column also
locks live tokens, and deadlocks"; "a new token changes the primary key of its row"); `revoke_tokens`
is the deliberate bulk-delete exception, and it is where a PK-move leaks under non-default isolation.

**Severity: Low.** It needs MySQL set to `READ COMMITTED`, which the project's own docs tell hosts
**not** to do ("Leave the isolation level as it is"); it self-heals on the next `revoke_sessions`;
and — relevant to this exercise — it is **not reachable by the RT-A10 threat model**: the
email-change token now requires the current password (the fix under test), so a password-less
session thief cannot drive `confirm_email_change`. It is a `revoke_sessions` robustness gap, not a
takeover, and it is a **newly exercised** path (the prior A10 report listed the two-session
`confirm_email_in_session` variant as NOT TESTED). Worth fixing by deleting sessions by
`token_hash` in a read-then-delete loop (as `revoke_session_by_id` already does) rather than by
`user_id`, if READ COMMITTED is to be supported.

---

## Severity summary

| Finding | Severity | Status on cb627ea |
| --- | --- | --- |
| RT-A10-1 (stolen fresh session → enrol 2FA / move email / reset password) | was High | **Closed.** 0 takeovers across A1–A9 on 3 DBs |
| Passwordless account via a host route on `find_recently_authenticated_user` + `add_password` | Low (host duty) | Open as a host responsibility; the fix documents it; library methods themselves refuse |
| RT-601 — session thief can pause the owner's authenticator with wrong codes (A7) | Low | Pre-existing, accepted; recovery code still works |
| RT-A10-2 — thief evicts the owner's new sessions in the example (Q3) | Low–Medium (availability) | Reproduced; time-bounded; stopped by one `change_password`; needs host rate-limit |
| `revoke_sessions` survivor under a race (Q2) | — | Low — one usable survivor under **non-default** MySQL READ COMMITTED (self-healing, not RT-A10-reachable); none under any default isolation |

## What was NOT tested

- **The real HTTP layer for Q1/Q2.** Q1 and Q2 were driven at the manager/store API that the
  example's handlers call directly; only Q3 went through the full router. The handler gating for
  Q1 was confirmed by reading `examples/browser_app.rs` (enroll/change_email now take the
  password).
- **bcrypt hashes** and a **custom `PasswordHasher`/`RateLimiter`/`SecretProtector`**: only
  `FastHasher` (Argon2id) and the in-memory limiter / `SecretKeys` were used.
- **`confirm_identity` / `complete_sign_in` as deterministic lock-held races vs `revoke_sessions`
  at every isolation level** beyond what B1/B3/B4 cover — the whole-sign-in and 2FA-finish paths
  were raced, but not every (held-lock × level) cell was enumerated for them.
- **The production Argon2 hasher's real timing** and human-paced RT-A10-2 over a live network
  (C1/C2 used the fast hasher and in-process `oneshot`).
- **MariaDB, `found_rows(false)`, `X-Forwarded-For` spoofing, proxy trust**, and isolation
  levels other than each server's default and the one alternate tested per server.
- **Whether `enrollment_binding`/`pending_secret` survive revocation** (RT-204's area) was not
  re-attacked; it was out of scope for this fix.

## Reproduce the strongest attacks

```bash
# From the worktree, with the two DB URLs exported (scripts/with-databases.sh sets them):
CARGO_NET_OFFLINE=true cargo test --all-features --test rt_sqlite --test rt_postgres --test rt_mysql -- --nocapture q1_
CARGO_NET_OFFLINE=true cargo test --all-features --test rt_sqlite --test rt_postgres --test rt_mysql -- --nocapture q3_
RT_ROUNDS=150 CARGO_NET_OFFLINE=true cargo test --all-features --test rt_mysql -- --nocapture --test-threads=1 q2_
```

PoC files (all uncommitted, under the worktree): `tests/rt/kit.rs`, `tests/rt/q1.rs`,
`tests/rt/q2.rs`, `tests/rt/q3.rs`, `tests/rt/browser_{sqlite,postgres,mysql}.rs`, and
`tests/rt_{sqlite,postgres,mysql}.rs`.

## Final verdicts

1. **A stolen fresh session, no password, can still take the account over?** — **HELD (defence
   intact).** No path enrolled 2FA, changed the email/user name, changed the password, or locked
   the owner out, on any of the three databases; the five-guess session limit held against
   parallel, dropped and queue-starved requests and across the 5-minute edge. One host-duty gap
   (a passwordless-account route on `find_recently_authenticated_user`) and one accepted nuisance
   (RT-601 authenticator pause) remain, neither a takeover.
2. **A session surviving `revoke_sessions` under a race?** — **HELD under default isolation; NOT fully settled under non-default MySQL READ COMMITTED.** No renewal/confirm/change/sign-in session survived `revoke_sessions` on SQLite, PostgreSQL, or MySQL at their default isolation; a second `revoke_sessions` and the naïve-revoke control both behave as expected. The sole exception is a two-session `confirm_email_change` racing `revoke_sessions` under MySQL `READ COMMITTED` (4/1440), which leaves one usable session alive until the next revoke — a documented-isolation robustness gap, Low severity, not reachable by a password-less thief.
3. **RT-A10-2 in the browser example?** — **BROKEN as described, but bounded.** Reproduced on all
   three databases: a thief with one cookie ends the owner's new sessions indefinitely, with no
   password, proof or rate limit. It stops the moment the owner completes one `change_password`
   (which the thief cannot block), so it is a time-bounded availability issue, not the durable
   lockout it was when chained with the now-fixed RT-A10-1.
