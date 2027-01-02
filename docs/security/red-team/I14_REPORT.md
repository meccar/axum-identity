# IdentityError::code(): red-team attack on a host that follows the rustdoc

- **Date:** 2027-01-02
- **Commit under test (copy):** the scratchpad worktree at `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-new`, file `src/core/errors/identity_error.rs` sha256 `39c265a7…`. This is NOT the same file as the live repo (`/Users/meccar/Projects/axum-identity/src/core/errors/identity_error.rs` = `90f7bb01…`); the live repo is ahead (it has `src/web/extractors`, `src/web/handlers`). I attacked only the copy, as instructed.
- **Scope:** `IdentityError::code()`, its rustdoc/example, `IntoResponse for IdentityError` (`src/web/error.rs`), and the whole sign-in / 2FA / registration / reset / confirm / email-change / password-change / admin surface reached through a real Axum router built to the letter of the example. Databases: SQLite, PostgreSQL, MySQL. Features: `web`, `mfa`, `bcrypt`.
- **Verdict:** Nothing above Low. `code()` is a pure, total, allocation-free `match` over `&self` that returns a fixed string; it leaks nothing the variant does not already carry, adds no timing, cannot panic, and cannot be reached by attacker-controlled bytes. It does expose, per documented design, distinctions that the crate's own HTTP body collapses (`USER_NOT_FOUND`, `DUPLICATE_USER_NAME`, `DUPLICATE_EMAIL`, `LOCKED_OUT`, and the split of `409 conflict` / `400 invalid request` / `500`). The rustdoc warns about all of these. Findings below are documentation/ergonomic, all Low or Informational.

PoC files (kept; target dir deleted):
- Host built from the example: `…/attack-new/tests/redteam_codes/redteam_host.rs`
- Attacks A1–A19: `…/attack-new/tests/redteam_codes/redteam_attacks.rs`
- Per-backend harness: `…/attack-new/tests/redteam_{sqlite,postgres,mysql}.rs`, runners `redteam_run.sh`, `redteam_run2.sh`
- All run logs: `…/attack-new/redteam_output/rt_*.txt`, `rt2_*.txt`, `rt3_*.txt`

Commands (RUN): `CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4 cargo test --no-default-features --features sqlite,web,mfa,bcrypt --test redteam_sqlite redteam_attacks -- --nocapture --test-threads=1`; for the servers, `DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh -c 'cargo test --features postgres,mysql,web,mfa --test redteam_postgres redteam_attacks …'` (same for mysql). All passed on all three databases.

## Findings

### NEW-1: `code()` tells an existing account apart where the crate's HTTP body does not — blind
- **Severity:** Low (the rustdoc documents it; it is the feature's purpose)
- **Where:** `src/core/errors/identity_error.rs` (`code()` table and "What a code can reveal"); contrast `src/web/error.rs`.
- **Preconditions:** a host that, per the example, replaces the body with `{"code": …}` on the managers' account-management methods (register, set_email, confirm, reset, admin).
- **Evidence:** RUN A11 (all DBs): the crate's `IntoResponse` maps `DuplicateUserName`, `DuplicateEmail`, `ConcurrencyFailure` all to `409 "conflict"`, and `InvalidUserName`/`InvalidEmail`/`InvalidPhoneNumber`/`PasswordValidation` all to `400 "invalid request"`. `code()` splits each group into distinct strings. RUN A5/A8/A19 (all DBs): with codes the host returns `409 DUPLICATE_USER_NAME` vs `409 DUPLICATE_EMAIL`; without codes both are `409 conflict`. So a stranger at `/register`, and a signed-in user at `/email` / `set_user_name`, learns whether a **name** or an **address** is taken, and which — an enumeration oracle the plain crate answer hides. Control (A5 "free + free" → `200 ok`) behaves.
- **What the code adds over the plain HTTP answer:** exactly the name/address/which-field distinction, plus `USER_NOT_FOUND` (A8 "locks nobody" → `404 USER_NOT_FOUND` vs `404 resource not found`) and `LOCKED_OUT` if a host ever surfaces it.
- **Normal host exposed?** Yes, a host that copies the example onto registration. **Ownership:** documented behaviour; the rustdoc ("USER_NOT_FOUND, DUPLICATE_USER_NAME, DUPLICATE_EMAIL and LOCKED_OUT tell that an account exists… answer the same in every case") and the security model "Registration" section both say so. Host's responsibility. Not a library defect.
- **Fix:** none required. Optional: the example handles only sign-in; add one line warning that the same `answer()` on `create`/`set_email` leaks `DUPLICATE_*`, so those routes need the "check your mail, same time" recipe, not bare `code()`.

### NEW-2: sign-in codes are clean, but `NotAllowed` (confirmation-required) is still a confirmed-password oracle through the codes too — blind, then matched to SEC-3
- **Severity:** Low (pre-existing, documented in the rustdoc and `SignInResult` advice)
- **Where:** sign-in path → `refused()` in the example → `NOT_ALLOWED`.
- **Evidence:** RUN A1 (all DBs, 22 user states × 7 server states): every refused sign-in — unknown, empty/NUL/CRLF/5000-char/unicode name, wrong password, locked, auto-locked, damaged hash, no password, two-factor, lockout-off — produces **one** answer, `401 INVALID_CREDENTIALS` with identical headers and body length (81 with codes, 19 without). The only split is `403 NOT_ALLOWED` for the *right* password of an unconfirmed user. RUN A17 confirms the attack this enables end to end: register an address (recipe hides whether it was taken), then sign in with your own password; if `require_confirmed_email` is on, a **pre-existing** address gives `401` (wrong password for the real owner) while a **free** address you just created gives `403 NOT_ALLOWED` — a reliable existence oracle. But the control shows this is not the code's doing: when the host maps `NotAllowed` to the same answer as a wrong password, known and free become identical (`401`/`401`). Same on all three DBs, both codes on and off.
- **Normal host exposed?** Only a host that both requires confirmation and returns a distinct answer for `NotAllowed`. The rustdoc's own `refused()` keeps `NotAllowed` distinct (`403`), so a host copying it inherits the oracle. **Ownership:** library docs say `NotAllowed` "confirms a password"; it is a known SEC-3 residue, host's responsibility. Not a new defect.
- **Fix:** none to `code()`. Optional doc note: the example's `refused()` returns `NotAllowed`→403; spell out that this is a confirmed-password signal and a host that must hide existence should fold it into `INVALID_CREDENTIALS`.

### NEW-3: the example's `answer()` relies on the crate's 503 having the right `Retry-After`; it also strips and re-adds `content-type`, but keeps every *other* header verbatim — blind
- **Severity:** Informational
- **Where:** rustdoc example `answer()` and `src/web/error.rs`.
- **Evidence:** RUN A6 (all DBs, queue full): `BUSY` → `503` with `retry-after: 1` and `content-type: application/json` preserved; `A6`/`a_busy_server…` in the suite confirms. RUN A9: `answer()` is never reached for middleware refusals (`authenticate`/`authorize`/`AuthenticatedUser` answer in plain text: `401 authentication required`, `403 operation not allowed`, `500 internal server error`) — so a host using the example gets a **mixed** content type across its API (JSON from handlers, text/plain from the layer). The example does not say so. No security impact; a client that assumes JSON everywhere breaks on the 401/403/500 from the middleware.
- **Ownership:** host/doc ergonomics. **Fix:** one sentence in the rustdoc: "the middleware (`authenticate`, `authorize`, `AuthenticatedUser`) answers in plain text; only errors returned from your handlers pass through `answer()`."

### NEW-4: `answer()` forwards an arbitrary generic `E`'s response but never its Debug/Display — so a secret-bearing `E` cannot leak through the code path; confirmed, no defect — blind
- **Severity:** Informational (a negative result worth recording)
- **Evidence:** RUN A7 (all DBs): drove every string-controlled field (names, emails, tokens, challenge, code, `x-customer`, `accept-language`) with CRLF, NUL, JSON-breakers, U+2028, a 120 KB string, `<script>`, and a custom `PasswordValidator` whose message is `"SECRET … \r\nx-evil:1"`. No response ever contained `SECRET` or `evil`; content-type stayed `application/json`; no panic; a real socket round-trip for `alice` vs `nobody` was byte-identical. `answer()` calls `error.into_response()` which for `Store(E)`/`PasswordHash`/`SecretProtection` yields a fixed `500 "internal server error"` and drops `E` entirely, then overwrites the body with `{code, message}`. An opaque `E` that is neither `Error` nor `Display` compiles and leaks nothing. The `PasswordValidation` message vector is also dropped by `code()`→`WEAK_PASSWORD` and by the body. So caller-controlled data cannot reach the code, text, status, or headers. Good.

## Not confirmed (hypotheses that failed)

| Hypothesis | Result |
| --- | --- |
| A race (delete/lock/set_password/set_email/touch) during sign-in leaks a code that differs from a plain wrong password | A2, 60 rounds × 5 mutations × 3 DBs: every *refused* attempt (wrong / unknown) = `INVALID_CREDENTIALS`. Only the *right*-password winner varies (`200`/`SECURITY_STATE_CHANGED`/`USER_NOT_FOUND`), which the attacker already knows the password for — no leak. |
| The hashing queue being full (`Busy`) answers a known user differently from an unknown one | A6, all DBs: `nobody`, `alice` (right & wrong), `locked`, `two-factor`, register(taken/free), reset(right/wrong token), change-password(right/wrong) all collapse to `503 BUSY` with `retry-after:1`; only the one probe whose place was taken *before* the queue filled (`reset` with a wrong token, no hash) escapes as `401` — same with and without codes, so not a code effect. |
| A row held by another transaction, with bounded lock wait, tells known from unknown | A4, all DBs: both `alice` and `nobody` give the same (`500` under SQLite/MySQL lock-wait; PostgreSQL `lock_timeout` hits only the real row → `500` vs `401`, but that is a store-timing channel independent of `code()`, already covered by SEC-3 residue). |
| Simultaneous registrations leak free vs taken through a non-`DUPLICATE` code | A13, 60×6 all DBs: free and taken both yield only `200`/`DUPLICATE_EMAIL`; no `CONCURRENCY_FAILURE` or other code appears for one and not the other. |
| The second step (2FA) leaks whether the code was right after the user changed / key missing / confirmation newly required | A10 + A14, all DBs: wrong vs right code both `401 INVALID_CREDENTIALS` on delete/lock/disable and on "confirmation required meanwhile" (`403 NOT_ALLOWED` both) and "key missing" (`500 INTERNAL_ERROR` both). |
| `code()` adds measurable time / differs between the errors that must look alike | A12, all DBs, interleaved, 20k samples: `answer()` for `PasswordMismatch`/`InvalidToken`/`InvalidCode` ≈ 6.0/6.2/6.2 µs and for `Store`/`PasswordHash`/`SecretProtection` ≈ 5.5/5.7/5.7 µs; the ~0.5 µs gap tracks the `message` string length, not `code()`, and is 4 orders of magnitude below the sign-in hash cost. `code()` itself is a `const fn` match. |

## Attacks stopped (by what, rounds, DB)

| Attack | Stopped by | Rounds / DB |
| --- | --- | --- |
| Sign-in enumeration via status/body/length/headers | one hash + three statements on a non-existent id for every refusal (SEC-3/SEC-11) | A1 22×7 states; A3 50×8 bursts; A15 50×8 with lockout cleared each burst; A18 60 bursts — all three DBs. One answer per state. |
| Parallel guesses telling known from unknown under strict isolation | SEC-11 lockout + SEC-3 uniform refusal | A3/A15/A18. The one residue: PostgreSQL `repeatable read`/`serializable` turn counted failures into `500` for the *known* user (A18: 60/60 known vs 0/60 unknown) — this is RT-312/SEC-5 (documented: "leave the default isolation"), not a code issue, and fails closed. |
| Secret in `E` / validator message reaching the wire | `into_response()` drops `E`; body overwritten | A7, all DBs, 6 payloads × 7 routes × 2 hosts. |
| Cross-customer existence leak via admin lock / role create | `USER_NOT_FOUND` vs lock-success, and role-name collision → `INTERNAL_ERROR` | A8: this is a host-design gap (one global role-name namespace, no organizations yet), not the crate's — see below. |

## B2B2B2C note (A8)
With no organization concept in the crate, one customer's admin creating a role whose normalized name another customer already uses gets `500 INTERNAL_ERROR` (unique-index violation surfaced via `Store`→`INTERNAL_ERROR`), and `code()` faithfully carries it. That is the documented "put it into `Store` to get its code" path. The leak (existence of another tenant's role/address) is entirely the host's: the crate has one global namespace and the rustdoc example's `text()` even shows the host must pick the customer itself — for an **unknown** name there is no account, so no customer, so the host falls back to a default text (A8: unknown→generic German, known→Acme text). A host must not derive the tenant from an unauthenticated lookup. Crate part: none. Host part: all.

## False positives (mine)
- Initial `SecretKeys::new("…", &[9;32])` panicked `WeakKey` — my test key, not a finding; fixed to a mixed-byte key.
- A3 first looked like "strict isolation leaks" until I noticed alice was locked after 5 and never written to again; A15/A18 clear the lockout each burst and show the real (documented RT-312) PostgreSQL-only `500` residue.

## Not tested
- The live repo's newer `code()` (`90f7bb01…`) and its `src/web/extractors`/`handlers` — I was given the older copy on purpose (blind part 1). My findings should be re-checked against the shipped file; the `code()` table may have changed and `WEAK_PASSWORD` is flagged as possibly-renaming.
- Real bcrypt/argon2 timing — I used a cheap `RtHasher` (allowed; the hash is not what is attacked). The absolute sign-in timings in A12 are not representative; only the *code-path* delta is.
- Cookie/CSRF transport (`authenticate_with`) with codes — I used Bearer; the middleware answers (plain text, NEW-3) are the same, but a cookie host's `no-store`/403 interplay was not driven.
- HTTP/2, proxies, compression (could re-introduce a length side channel a host must avoid).
- RT-T09-* (external logins) — excluded per brief.

## Test-suite gaps observed
- `tests/contract/error_codes.rs` asserts the refused-sign-in and refused-2FA equivalences well, but has **no** test that the example's `answer()` leaks `DUPLICATE_USER_NAME`/`DUPLICATE_EMAIL` on `create`/`set_email` where the crate body says only "conflict" — i.e. no negative test for the NEW-1 oracle a host inherits by copying the example onto registration.
- No test interleaves codes-on vs codes-off to assert the *set* of distinctions a host gains (my A11 does this; worth adopting as a regression so a future variant that collapses e.g. `USER_NOT_FOUND` into `INVALID_CREDENTIALS` is a deliberate, tested choice).
- No test drives a secret-bearing custom `PasswordValidator`/`E` through `answer()` to prove the body never carries it (my A7).

## Relation to past findings (part 2)
- NEW-1/NEW-2 are new surfacings, through `code()`, of the already-accepted SEC-3 "Registration still tells whether a name or address is taken" and the SEC-3 `NotAllowed` confirmed-password residue. `code()` does not worsen them beyond making the name/address distinction machine-readable; the rustdoc anticipates it.
- A18's PostgreSQL `500`-for-known-user under non-default isolation is RT-312 / the SEC-5 "leave the default isolation" note, re-confirmed; `code()` carries it as `INTERNAL_ERROR`, fail-closed.
- I found no incomplete fix: the `code()`/`IntoResponse` pair keeps `INVALID_CREDENTIALS` and `INTERNAL_ERROR` grouped exactly as `secret_reasons_share_the_answer_and_the_code` in `src/web/error.rs` requires, on all three DBs.

## Proposed lessons
- When a library adds a machine-readable discriminator (an error code, a typed enum) over an API that previously collapsed cases into one response, test the *delta* explicitly: enumerate every pair the new discriminator separates and assert that the separation is intended. A code is a side channel by design; the review question is "which existing equivalence classes does it break, and is each break documented?". Evidence: A11 found `409 conflict`→3 codes and `400 invalid request`→4 codes purely from reading both mappings; the contract suite tested the groupings that stay together but not the ones the code pulls apart. Belongs in: `.claude/rules/testing.md` (negative-test guidance) or `.claude/rules/security.md`.
- A rustdoc example that is also a shipped pattern should be attacked on *every* route a host would copy it onto, not only the one it demonstrates. The `code()` example shows sign-in (safe) but the same `answer()` on `create`/`set_email` leaks `DUPLICATE_*`; the gap is in the reader's generalization, which is where hosts get hurt. Evidence: A5/A8/A19 vs A1/A17. Belongs in: `.claude/rules/security.md`.
