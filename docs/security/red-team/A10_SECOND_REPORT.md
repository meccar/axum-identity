# RT-A10-1 fix — second independent attack report

**Tested commit:** `177abd47baabd632940fff9b0c0f6aafa50af542` (local `develop`, checked out
**detached** in worktree `optimistic-meitner-bf91cf`). It contains the fix
`cb627eaecf91d41ba79c1686832ea8eb18cafba8` — confirmed with
`git merge-base --is-ancestor cb627ea HEAD` (exit 0). `develop` had advanced past the
`e3c9bc6` named in the brief to `177abd4` ("Merge branch 'restore-docs-on-master' into develop"),
which re-added `docs/`; the fix commit is still an ancestor, so the target holds.

This is a **second** independent attack, by a session that wrote neither the fix, the first
attack ([`A10_FIX_REPORT.md`](docs/security/red-team/A10_FIX_REPORT.md)), nor the first re-attack.
I designed and ran my own proof-of-concept harness **before** reading the earlier reports, then
read them to compare (below). **This is an AI review. It is not a substitute for a review by a
person from outside.** I did not take any comment, test or document as proof; every claim below is
a run.

## What the fix does (read, not trusted)

`begin_enrollment`, `change_email` and `generate_email_change_token` each gained a `password`
argument and route through one helper, `SignInManager::require_proof_and_password(session,
password, second_factor)`: a recent sign-in (`recent_session`), a second-factor-fresh proof for a
2FA user where asked (`require_fresh_proof`), then the password compared with `check_password_of`
— counted in the session **before** the compare, five wrong ones end the session, a right one is
given back, a passwordless account is `PasswordMismatch`. `change_password` already required a
second-factor-fresh proof for a 2FA user; `confirm_enrollment`, `disable`,
`regenerate_recovery_codes` and `confirm_identity` already take a code or password. The browser
example sends the password to `/two-factor/enroll` and `/email/change`.

## Environment

| | |
| --- | --- |
| Host | macOS (Darwin 25.5.0), 8 cores |
| Toolchain | rustc 1.100.1; `CARGO_NET_OFFLINE=true`, no downloads |
| SQLite | libsqlite3-sys bundled (3.51.0), WAL, `synchronous=OFF` (the harness build) |
| PostgreSQL | 17 in Docker via `scripts/with-databases.sh` (`DOCKER_CONTEXT=orbstack`); container auto-removed |
| MySQL | 8.4 in Docker, same; container auto-removed |
| Hashers | `FastHasher` (Argon2id, weak params) from `tests/common` for the races/part 1; the **real** `Argon2PasswordHasher::default()` for the part-3 owner-vs-thief timing; a `Counting` wrapper counts real password compares |

All three servers were real and running: **no `NOT RUN` line appeared** in any run reported here
(checked). The proof-of-concept is uncommitted, under `tests/redteam_a10/` and
`tests/redteam_a10_{sqlite,postgres,mysql}.rs`; the browser example is `#[path]`-included so the
HTTP attacks hit the shipped router. Each attack prints a labelled line and asserts the defence;
each race has a **control** (a naïve read-then-delete revoke, or an unlimited check) that produces
survivors when the defence is absent. Isolation levels driven explicitly:
SQLite WAL (SERIALIZABLE); PostgreSQL `READ COMMITTED` (default) and `REPEATABLE READ`;
MySQL `REPEATABLE READ` (default) and `READ COMMITTED`.

---

# Part 1 — everything that trusts a recent sign-in (incl. over HTTP)

**Verdict: HELD** on SQLite, PostgreSQL and MySQL, at the manager API and through the browser
example's HTTP router. No takeover path RT-A10-1 opened is reachable without the current password;
the five-guess session cap holds under parallel and dropped requests and across the 5-minute edge;
the per-operation questions in the brief's table resolve in the defence's favour. The one
documented host-duty gap and the accepted nuisances reproduce (both Low), nothing new above them.

### Commands
```
# library, every backend (ROUNDS unused by part 1):
cargo test --release --features mfa --test redteam_a10_sqlite -- --nocapture library::
DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh -c '
  cargo test --release --no-default-features --features postgres,mfa,web --test redteam_a10_postgres -- --nocapture library::
  cargo test --release --no-default-features --features mysql,mfa,web   --test redteam_a10_mysql    -- --nocapture library::'
# HTTP, through the shipped router (SQLite):
cargo test --release --features mfa --test redteam_a10_sqlite -- --nocapture http::
```

### Attacks, attempts and results

**P1.1 — guesses per stolen session, parallel and dropped** (`library::p1_guesses_in_parallel_and_dropped`).
40 stolen sessions × 40 parallel requests each, spread across the four password-taking endpoints
(`begin_enrollment`, `change_email`, `generate_email_change_token`, `change_password`), run both
straight and with requests dropped at random points mid-hash.

| DB / isolation | most compares charged to one session | successes | account changed |
| --- | --- | --- | --- |
| SQLite | 5 (both) | 0 | no |
| PostgreSQL READ COMMITTED | 5 / dropped 5 | 0 | no |
| PostgreSQL REPEATABLE READ | 4 / 4 (counter fails closed with serialization errors) | 0 | no |
| MySQL READ COMMITTED | 5 / 5 | 0 | no |
| MySQL REPEATABLE READ | 5 / 5 | 0 | no |

**Control:** `check_password_async` with no session counter checks **40 of 40** on every DB. Under
PostgreSQL REPEATABLE READ the counter update hits serialization errors under 40-way contention,
so guesses are *refused* (fail closed), never extra. Dropped/cancelled requests never leak a sixth
compare. The account's `two_factor_enabled` and `email` are unchanged after every run.

**P1.2 — the 5-minute edge and clock skew** (`library::p1_the_five_minutes`), proof ages
0 / 295 / 302 / −55 / −70 s, right and wrong password, all five endpoints, each DB. Inside the
window a wrong password gives `PasswordMismatch`; at 302 s and at −70 s (skew beyond the 60 s
allowance) every endpoint gives `ProofRequired` **before** the password is looked at (so a wrong
password at the edge learns nothing). `find_recently_authenticated_user` returns `Ok` inside the
window regardless of the password — correct: it is the "recent sign-in is the bar" helper and
does not claim password knowledge (see P1.7). Identical on SQLite/PG/MySQL.

**P1.3 — `confirm_enrollment` / `confirm_email_change` in a session the thief shares**
(`library::p1_shared_sessions`, 20 rounds × 3 DBs). Brief's question: can a thief finish, spoil or
take over what the owner began in a shared session?

| Probe | result (every DB) |
| --- | --- |
| spoil the owner's enrolment with 5 wrong codes | yes — **but it ends the shared session for both** (20/20); the owner simply re-enrols |
| replace the pending enrolment without the password | **0** |
| finish the owner's enrolment from *another* session (binding) | **0** |
| finish with a code the thief actually saw | 20 — but it enables the owner's own device; the owner still signs in (20/20) and the code is then used up (20/20) |
| confirm an email change with a made-up token / other address / other user | **0 / 0 / 0** |
| the email-change token after the asking session is signed out | **dead** (20/20); control (no thief) finishes 20/20 |

Spoiling is self-defeating (it ends the attacker's session) and recoverable; nothing is finished,
replaced or confirmed without the password or the owner's own code.

**P1.4 — `disable` / `regenerate_recovery_codes` with one code or one recovery code seen**
(`library::p1_one_code_seen`, 20 rounds × 3 DBs).

| Probe | result | takeover? |
| --- | --- | --- |
| mint 10 recovery codes with **one recovery code** | **refused** (0) — needs an authenticator code | — |
| mint 10 recovery codes with **one seen authenticator code** | yes (20/20); the owner's old recovery codes die; the thief's codes **survive a password reset** (the owner's reset rotates the stamp but does not delete recovery codes) | No — the thief still lacks the post-reset password; a recovery code is only the *second* factor |
| turn 2FA **off** with **one recovery code** | yes (20/20); it ends the owner's other sessions | No — the surviving stolen session then still cannot enrol, change password or change email without the password (0 / 0 / 0); the owner signs in with the password alone |
| does `disable` refresh the stolen session's proof? | **no** (0) — `change_session` keeps the old sign-in time | — |
| the same from a >5-min session | **refused** (0) | — |

Two bounded observations, both **Low, no takeover**: (a) one *unused* authenticator code lets a
thief mint recovery codes that outlive a password reset — the owner must additionally regenerate
codes or re-key 2FA to evict them (heavy precondition: an unused code; my probe cleared the replay
guard to supply one); (b) one recovery code lets a thief downgrade the owner to one factor and
drop the owner's other sessions — documented (`disable` takes only a second factor), the owner
recovers by signing in. Neither grants the account.

**P1.5 — `change_password` with 2FA on: is the check the same everywhere?**
(`library::p1_new_password_with_two_factor`, 3 DBs). `SignInManager::change_password` and
`change_email` both demand a second-factor-fresh proof: `Ok` at a fresh "pwd mfa" proof,
`ProofRequired` at 302 s, with a password-only proof, or with an unknown method.
`IdentityManager::change_password` (the low-level manager method) takes **no** fresh proof — but
it needs the current password, and the README says to prefer the `SignInManager` method; a
password-less thief cannot use it. Without 2FA, an old session plus the password is enough
(documented).

**P1.6 — profiting from the owner's own fresh proof** (`library::p1_profit_from_the_owners_proof`,
100 rounds × 2 isolations × 3 DBs). Four thieves hammer `find_recently_authenticated_user`,
`disable`, `regenerate_recovery_codes` on the shared stolen session while the owner runs
`confirm_password` / `confirm_identity` in it. **Thief profited: 0; stolen token still works after
the owner's proof: 0** on every DB — the owner's `confirm_password` rotates the session token, so
the thief's held token dies rather than becoming fresher.

**P1.7 — the host-duty gap: a first password behind `find_recently_authenticated_user`**
(`library::p1_a_first_password_after_a_recent_sign_in`, 3 DBs). On a **passwordless** account a
stolen fresh session passes `find_recently_authenticated_user`; feeding that user to
`IdentityManager::add_password` sets a first password, after which the thief signs in (`Success`)
— reproduced end to end on SQLite, PostgreSQL and MySQL. This is the **host-duty gap** the first
attack also found (RT-X1): the method doc warns `find_recently_authenticated_user` does not prove
password knowledge and lists user-name/email as takeover-class, but **does not name
`add_password` / setting a first password**, which `add_password` itself cannot gate on a current
password (there is none). **Severity Low** (host responsibility; no shipped example wires this;
library methods that *have* a password all refuse). Worth one more line in the method doc /
checklist: a first password on a passwordless account is takeover-class too — gate it on possession
proof beyond a recent sign-in (e.g. an email round-trip), not on `find_recently_authenticated_user`.

### Over HTTP, through the browser example's router (SQLite)

**P1.8 — thief with the owner's cookie + CSRF token, no password**
(`http::http_thief_without_the_password`). `POST /two-factor/enroll`, `/email/change`,
`/password/confirm`, `/password/change` with a wrong password → **401/400 on all four**; `/me`
afterwards shows `two_factor:false`, `email` unchanged; a fresh owner login still returns 204.
**P1.9 — parallel guesses capped over HTTP** (`http::http_parallel_guesses_are_capped`): 24
parallel wrong-password `/two-factor/enroll` → all 401, 0 successes; the owner's *right* password
immediately after → 401 (the session is gone after five). **P1.10 — origin before session**
(`http::http_cross_site_cookie_is_refused`): a stolen cookie sent cross-site to `/password/confirm`
→ **403** (the origin check runs before the session). `GET /me` cross-site returns 200 — not a
finding: it is a safe method, it changes nothing, and CORS stops a cross-origin page from reading
the body (so the CSRF token it carries is not exposed). **P1.11 — 2FA change_password over HTTP**
(`http::http_two_factor_change_password_needs_the_code`): thief `/password/change` without the
password → 401; after the owner makes a password-**only** proof (`/password/confirm`),
`/password/change` is still **403** (the second factor is required). The handler gating matches the
library everywhere tested.

### Part 1 severities
| Finding | Severity | Status |
| --- | --- | --- |
| Every RT-A10-1 takeover path without the current password | — | **Closed** (0 across P1.1–P1.11, 3 DBs + HTTP) |
| First password on a passwordless account via `find_recently_authenticated_user` + `add_password` | **Low** (host duty) | Open as host responsibility; doc names user-name/email but not `add_password` |
| One *unused* authenticator code → recovery codes that outlive a password reset | **Low** | No takeover; owner must re-key 2FA to evict |
| Session thief can pause the authenticator / downgrade to 1FA with a seen factor | **Low** | Pre-existing/accepted (RT-601); recovery code still works |

---

# Part 2 — four races against `revoke_sessions`

**Verdict: HELD under every database's default isolation. The only real survivors are the
known RT-A10-3 under *non-default* MySQL `READ COMMITTED`, which I reconfirm and broaden — and
which a password-less thief cannot cause.** After `revoke_sessions` returns `Ok`, no session from
before survived (`old_token_works: 0` in every cell), and nothing begun in an ended session carried
over (`pending_survived: 0`).

### Method
One harness (`tests/redteam_a10/races.rs`) races `revoke_sessions` against each acting operation,
**300 rounds** per operation per mode per isolation. Modes: **Plain** (both fire with randomised,
self-calibrating delays — lucky timing), **Meet** (a blocker holds the acting session's row
`FOR UPDATE`, or an SQLite write lock, so the operation and the revoke collide **in the middle** of
their transactions — `both_waited` counts the confirmed overlap), **Decoy** (the blocker parks the
revoke's sweep at a *decoy* session row so the sweep is in flight when the operation commits),
**Drop** (the operation is dropped at a random await). A **survivor** = after `revoke_sessions`
returns `Ok`, `list_sessions` is non-empty / a held token still authenticates. The acting
operations: `confirm_email_change` in the **same** session (`EmailSame`) and in a **second**
session (`EmailSecond`), `change_password` (`NewPassword`), `confirm_enrollment` (`TurnOn`),
`disable` (`TurnOff`), change-device (`ChangeDevice`), `confirm_password` (`ConfirmPassword`), a
plain sign-in (`SignIn`), a whole 2FA sign-in (`SignIn2f`), a **password-less thief's** no-password
operations alone (`ThiefNoise`), and those **while the owner runs `confirm_password` in a second
session** (`ThiefNoiseOwnerConfirms`). Controls: a naïve read-then-delete revoke (`race_0`) and the
old-password race (`race_6`).

### Result — the controls fire on every backend
Naïve-revoke control (`race_0`, 100 rounds, Plain + held-lock), survivors per 100 (sample):

| | EmailSecond | NewPassword | TurnOn |
| --- | --- | --- | --- |
| SQLite Plain | 23 | 34 | 43 |
| PostgreSQL READ COMMITTED Plain / held-lock Decoy | 51 / 26 | 62 | 61 / 48 |
| PostgreSQL REPEATABLE READ Plain | 20 | 36 | 12 |
| MySQL READ COMMITTED Plain / held-lock Meet | 55 / 37 | 69 | 47 |
| MySQL REPEATABLE READ Plain | 35 | 69 | 64 |

So the harness demonstrably detects a surviving session on **every** backend and isolation. The
**real** `revoke_sessions` (bulk delete by predicate) produced the counts below.

### Result — the real `revoke_sessions`
Across 300-round runs of all ten operations × four modes × the isolations above
(SQLite; PG RC/RR; MySQL RC/RR): **`survived: 0, old_token_works: 0, pending_survived: 0`
everywhere, with two documented exceptions:**

1. **Concurrent fresh sign-ins** (`SignIn`, `SignIn2f`) leave a new session — counted apart as
   `new_sign_in` (e.g. SQLite 111–155 of 300). These are the documented "a sign-in that finishes
   at the same moment can start a new session; if the password may be known, change it instead."
   They need the password (and a code for 2FA), do not revive a revoked session, and are killed by
   the stamp rotation `change_password` performs (shown in `race_6` below). **Not a defect.**

2. **MySQL `READ COMMITTED` (non-default) only — RT-A10-3**, a session that gets a **new token**
   mid-sweep in a session *other* than the one the DELETE is currently working through:

   | Operation (second-session / renewing) | survivors / 1200 rounds, MySQL READ COMMITTED |
   | --- | --- |
   | `confirm_email_change` in a second session (`EmailSecond`) | **9** (Plain 1, Meet 7, Decoy 0, Drop 1) |
   | `confirm_enrollment` (`TurnOn`) | **1** (Decoy) |
   | `confirm_password` driven by the owner in a second session (`ThiefNoiseOwnerConfirms`) | **17** (Plain 11, Meet 2, Decoy 4) |
   | **`ThiefNoise` — password-less thief's own operations alone** | **0** |

   Every survivor has `old_token_works: 0` — it is the **renewed** session, matching the mechanism:
   `revoke_tokens` deletes `WHERE user_id = ? AND purpose='session'` (a bulk predicate), while the
   renewing statement moves the row's primary key (`token_hash`); under MySQL RC the secondary-index
   scan can miss a row whose PK moves, so the fresh session escapes while the DELETE still reports
   rows. Under MySQL's **default** `REPEATABLE READ`: **0 / 1200** for every one of these. Under
   **PostgreSQL** (both isolations) and **SQLite**: **0**.

**Can a password-less thief cause RT-A10-3?** **No.** `ThiefNoise` (the thief firing only
no-password operations — wrong `confirm_password`, failed `confirm_enrollment`, failed
`begin_enrollment`, idle reads — against `revoke_sessions`) produces **0** survivors on MySQL RC.
Every reproduction requires a **token renewal**, and every renewing operation
(`confirm_email_change`, `confirm_password`, `confirm_enrollment`) needs the password or a code the
thief does not have. The 17 `ThiefNoiseOwnerConfirms` survivors are the **owner's** renewed session
(the owner ran `confirm_password` with the password); the thief only supplied concurrent load.

### Result — a new password leaves no old-password session (`race_6`, 300 rounds × configs)
`change_password` raced against a concurrent sign-in with the *old* password, with and without 2FA,
and with the user row held under lock so the two genuinely overlap (`both_waited: 300`). On every
DB the concurrent old-password sign-in sometimes completes and gets a token ("old password got a
token" 50–150 of 300), but on the real path **`OLD PASSWORD LIVES: 0` and `NOT ONE SESSION: 0`** —
the stamp rotation invalidates that session. The naïve-revoke-style control fires: `OLD PASSWORD
LIVES` 10 (MySQL RC), 22 (SQLite), 73 (MySQL RR), 77 (PG RC). So: **a new password at the same
moment leaves no session of someone who knows only the old one.**

### Robustness note (not a survivor)
Under **non-default PostgreSQL `REPEATABLE READ`**, `revoke_sessions` itself can return a
serialization error (`40001`) under concurrent load (e.g. 24–59 of 300 in Plain mode) — it **fails
closed** (`survived: 0`) and the caller must retry. On MySQL, the acting operation occasionally hits
a deadlock (`1213`) that the operation surfaces as a refusal; `revoke_sessions`' own
deadlock-retry (`delete_tokens`) kept `revoke_err: {}` for MySQL throughout.

### Part 2 severities
| Finding | Severity | Status |
| --- | --- | --- |
| Session surviving `revoke_sessions` at any **default** isolation | — | **None** (0 survivors, controls fire) |
| RT-A10-3: renewed second-session survivor under **non-default MySQL READ COMMITTED** | **Low** | Reconfirmed + broadened (now also `confirm_password`, `confirm_enrollment`); non-default isolation (docs say leave default); **not thief-reachable**; self-heals on a second revoke (per the first report's explicit test and the mechanism) |
| `revoke_sessions` serialization error under non-default PG REPEATABLE READ | **Low** (robustness) | Fails closed; caller retries |

---

# Part 3 — RT-A10-2 in the browser example

**Verdict: BROKEN but bounded, extended.** The thief's unlimited session eviction is confirmed,
and I show a **new** facet the first attack left untested: a thief sweeping session-deletion can
**starve the example's in-session `change_password` flow**. But the thief **cannot** block the
password-reset-by-mail path, the `revoke_sessions`-then-change path, or the session-independent
`IdentityManager::change_password` — so there is **no durable lockout**. Severity Low–Medium
(availability), host-remediable.

### Commands
```
cargo test --release --features mfa --test redteam_a10_sqlite -- --nocapture owner:: library::p3
DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh -c '
  cargo test ... --test redteam_a10_postgres -- --nocapture library::p3
  cargo test ... --test redteam_a10_mysql    -- --nocapture library::p3'
```

### P3.1 — can the thief keep the owner from setting a new password?
`owner::p3_the_owner_against_a_thief_who_ends_sessions`, SQLite, **real Argon2** (so the change's
~40–75 ms hashing is the real window), 60 rounds per row. The thief holds one cookie and loops
`list_sessions` + `revoke_session_by_id` on every session that is not its own.

| Owner's strategy / thief | owner got through | sessions the thief ended |
| --- | --- | --- |
| no thief (control) | 60 / 60 | 0 |
| **sign-in → `change_password(session)`, thief sweeping with no pause** | **0 / 60** | 60 |
| same, thief every 20 ms | 0 / 60 | 60 |
| same, thief every 100 ms | 59 / 60 | 2 |
| **owner runs `revoke_sessions` first, then signs in and changes** | **60 / 60** | 0 |
| owner uses `IdentityManager::change_password` (no session) | **60 / 60** | 0 |
| administrator locks then unlocks, then the owner changes | 60 / 60 | 0 |

So **yes**: in the shipped example's flow (sign in → `change_password` on that session), a thief who
floods the *unlimited* `/sessions` + `DELETE /sessions/{id}` can delete the owner's new session
between sign-in and the hash completing, and the owner gets through **0 of 60**. This *extends*
RT-A10-2 — the first attack said the thief "did nothing at that moment" and concluded
`change_password` cannot be blocked; it can, in this specific flow, because the handler binds the
change to a session the thief can delete. **But the thief cannot block the escapes**: killing the
thief first (`revoke_sessions`), or any session-independent change, gets the owner through 60/60.

### P3.2 — does a reset by mail always get the owner out, also with 2FA?
`library::p3_a_reset_by_mail_gets_the_thief_out`, 100 rounds × {2FA off, 2FA on} × isolations × 3
DBs, with four thieves (evict sessions, spam `confirm_enrollment`/`confirm_password`, and **failed
sign-ins**) running throughout.

| DB / isolation | reset `Ok` | a session lives after reset | owner back in (after `reset_access_failed_count`) |
| --- | --- | --- | --- |
| SQLite (2FA on) | 100/100 | **0** | 100/100 |
| PostgreSQL READ COMMITTED (2FA on) | 100/100 | **0** | 100/100 |
| PostgreSQL REPEATABLE READ (2FA off/on) | 68 / 87 | 1 / 0 | retry on serialization error |
| MySQL REPEATABLE READ (2FA off/on, **default**) | 100/100 | **0** | 100/100 |
| MySQL READ COMMITTED (2FA on) | 100/100 | **0** | 100/100 |

At every **default** isolation the reset-by-mail (`generate_password_reset_token` +
`reset_password`) **always** succeeds and evicts the thief — including with 2FA on and under the
thief's flood — because it rotates the security stamp on the user, independent of any session the
thief can delete. The thief's failed sign-ins can trip the owner's auto-lockout; the owner (own
mailbox) clears it with `reset_access_failed_count` and signs in (100/100). Under **non-default**
PostgreSQL `REPEATABLE READ`, `reset_password` can hit a serialization error under the concurrent
load (32/13 of 100 failed closed, retryable); the single "a session lives: 1" there is a
failed-reset round (nothing was reset), consistent with fail-closed. One minor nuisance: a thief
with a **recovery code** can invalidate a *pending* reset token by calling `disable` (which rotates
the stamp) after the mail is sent (`Err(InvalidToken)`) — the owner re-requests; it does not stop
the next reset.

### P3.3 — rate-limit exhaustion
The example's `/sessions` and `DELETE /sessions/{id}` carry **no rate limit and no fresh-proof
gate** (confirmed by reading the router and by P3.1's unthrottled sweeps). The password-change
limit is keyed **by session** in the example (per the README), so a thief with a stolen session
**cannot** use up the owner's limit: the owner signs in afresh and gets a new session key. The
reset-request limit is by user, but the reset still lands (P3.2).

**How long it lasts / what stops it.** The harassment lasts as long as the stolen cookie is valid
(8 h, or 14 days "stay signed in"). It stops the moment the owner uses any session-independent
path — a password **reset by mail** (always available, even with 2FA), `revoke_sessions`-first, or
`IdentityManager::change_password` — none of which the thief can block. **Host remediation:**
rate-limit `/sessions` and `DELETE /sessions/{id}`, and/or require a fresh proof to delete a
session other than the caller's own.

### Part 3 severities
| Finding | Severity | Status |
| --- | --- | --- |
| RT-A10-2: thief evicts the owner's new sessions with one cookie, no password/proof/limit | **Low–Medium** (availability) | Reproduced on 3 DBs; host-remediable |
| **New:** thief can starve the example's in-session `change_password` flow | **Low–Medium** (availability) | Extends RT-A10-2; **no durable lockout** — reset-by-mail / revoke-first / `IdentityManager::change_password` all defeat it |

---

# Comparison with the earlier reports (read after my own attack)

I reach the **same** top-line verdicts as `A10_FIX_REPORT.md` and the two hand-over notes, by an
independent harness, and I close two of their explicit **NOT TESTED** gaps:

- **"The real HTTP layer for Q1"** (their gap): closed — P1.8–P1.11 drive enroll / change_email /
  change_password / confirm_password through the shipped router with cookie + CSRF + Origin, and
  add the cross-site origin check.
- **"Can the thief keep the owner from setting a new password?"** (the brief's own untested item,
  "the thief did nothing at that moment"): answered — P3.1 shows the thief **can** starve the
  example's in-session flow, but not the reset-by-mail / revoke-first / manager-API escapes.
- **RT-A10-3**: I reconfirm the first attack's `confirm_email_change`-second-session survivor under
  MySQL READ COMMITTED (9/1200 here) and **broaden** it to `confirm_password` (17) and
  `confirm_enrollment` (1), and I answer the brief's specific question — a password-less thief
  **cannot** cause it (`ThiefNoise` 0), because every reproduction needs a password/code-gated
  renewal.

Where I differ: nothing material. I did not re-derive their RT-601 pause beyond P1.4's downgrade
probe, and I treated the first-password gap (their RT-X1) as still worth one more doc line
(it names user-name/email but not `add_password`).

---

# NOT TESTED

- **bcrypt** hashes and any **custom** `PasswordHasher` / `RateLimiter` / `SecretProtector` — only
  `FastHasher`/`Argon2PasswordHasher`, `InMemoryRateLimiter` and `SecretKeys` were used.
- **MariaDB**, **`found_rows(false)`**, and isolation levels other than each server's default and
  the one alternate per server (no `SERIALIZABLE` on PG/MySQL).
- **Part 2 / Part 3 over the real HTTP router** — the races and the reset-by-mail were driven at
  the manager API the handlers call; only Part 1 and the session-eviction (P3.1) went through the
  router. The HTTP self-heal of an RT-A10-3 survivor was not driven end to end over HTTP.
- **A second `revoke_sessions` clearing an RT-A10-3 survivor** was not re-run in my harness; I rely
  on the first report's explicit self-heal test and the PK-move mechanism.
- **The one-unused-code → recovery-codes-survive-reset** path (P1.4b) used a cleared replay guard to
  supply an unused code; it was not reproduced against a code observed live within one TOTP step.
- **Network-paced (not in-process) RT-A10-2**, proxy/`X-Forwarded-For` trust, and the `limit_address`
  layer placement variants.
- **`enrollment_binding` / `pending_secret` survival across revocation** (RT-204 area) and any
  non-A10 finding were out of scope.
- **MySQL deadlock frequency as a DoS** was observed (acting operations occasionally `1213`) but not
  measured as an availability finding.

---

# Final verdicts

1. **Everything that trusts a recent sign-in (incl. over HTTP): HELD.** No RT-A10-1 takeover path
   is reachable without the current password, on SQLite, PostgreSQL or MySQL or through the browser
   example's router; the five-guess cap, the 5-minute edge and the second-factor requirement all
   hold. Open, both **Low** and neither a takeover: the host-duty first-password gap on
   `find_recently_authenticated_user` + `add_password` (doc should name it), and the accepted
   seen-factor nuisances.

2. **Four races against `revoke_sessions`: HELD at every default isolation.** No renewal, change,
   confirmation or sign-in left a surviving pre-existing session; controls fire on every backend; a
   new password leaves no old-password session. The only real survivors are **RT-A10-3 under
   non-default MySQL `READ COMMITTED`** (renewed second-session, self-healing, **Low**), which a
   password-less thief **cannot** cause. **Not settled only in the sense that RT-A10-3 remains open
   under that one non-default configuration**; under supported defaults it is HELD.

3. **RT-A10-2 in the browser example: BROKEN but bounded.** A thief with one cookie evicts the
   owner's new sessions and — newly shown — can starve the example's in-session `change_password`,
   with no password/proof/rate-limit. It is a time-bounded **availability** issue, not a durable
   lockout: a password reset by mail (always, even with 2FA), `revoke_sessions`-first, or
   `IdentityManager::change_password` get the owner back in, and the thief cannot block them. Host
   remediation: rate-limit and fresh-proof-gate the `/sessions` endpoints.

**A finding above Low stops a release; I found none above Low.** This is an AI agent's review and
does not replace one by a person from outside.
