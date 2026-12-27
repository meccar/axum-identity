> The attacker's report of pass 4, word for word, 27 December 2026. Its IDs and severities are those of the attacker. [The combined report](../RED_TEAM_REPORT.md) says what was checked again, and what was corrected.

Red-team pass 4 (DoS, Rust/library boundaries, supply chain). Worked only in copy rt/a4; PoCs: tests/contract/redteam_a4.rs, tests/contract/redteam_a4_mysql.rs, tests/redteam_dos.rs. Real repo unchanged. All 3 backends run.

=== CONFIRMED FINDING ===

RT-401 — Cancelled transactional call poisons a MySQL pool connection → DoS. Severity: MEDIUM. Confidence: high. MySQL ONLY (SQLite/PostgreSQL safe).
Component: every store method using pool.begin() — session_store::update_user_and_session (confirm_password, change_password, change_email, two-factor confirm/disable), security_token_store::confirm_contact/delete_expired_tokens, base_store bulk ops (base_store.rs:323, session_store.rs:62, security_token_store.rs:164).
Root cause: sqlx-mysql 0.9.1 TransactionManager::begin increments transaction_depth AFTER the BEGIN round-trip. If the future is dropped during that await, depth is still 0, so the drop-guard rollback is a no-op while the server has started a transaction. The identical Postgres bug WAS fixed in 0.9.1 (CHANGELOG #4394); MySQL was not, SQLite is worker-based and safe — so MySQL is uniquely exposed.
Evidence (rt402_pool_diagnosis isolates by call type):
 - confirm (transaction): "no connection 4 s after call 26 ... pool size 1 idle 0", then "connection back: false after another 70.00s"; processlist showed orphaned Sleep connections holding transactions.
 - sign-in (no tx) and authenticate_session (no tx): "never lost in 1500 calls".
Impact: one authenticated user (confirm_password/change_password/change_email need a valid session; confirm_email needs a valid token) who repeatedly hangs up mid-request starves the MySQL connection pool — a lasting outage for all users — and leftover open transactions block other writers (observed a concurrent sign-in stall). No partial write/corruption (tx left open, never commits). SQLite and PostgreSQL did NOT reproduce (rt_cancellation_at_random_moments: 250 random-moment cancellation rounds, "always exactly one password works"). Normal MySQL host exposed if no hard request timeout. Library/host split: upstream sqlx defect, but axum-identity is the exposure and the docs don't warn. Fix: bump to a sqlx release fixing MySQL begin cancel-safety, or validate/reset the pooled connection (is_in_transaction) before reuse; meanwhile document "set a request timeout on MySQL".

=== NOT CONFIRMED (attacked, stood up) ===

H-401 hashing-queue cancellation — SAFE, all backends. Aborting 5 in-flight sign-ins freed exactly 3 places, left 2 hashes running; capacity returned to 5 after cancellations AND 40 panicking hashes; 250 random-moment cancel rounds left exactly one password valid each round. Queue is cancel- and panic-safe.

H-402 sign-in flood — SAFE, SQLite. 145 concurrent wrong-password sign-ins (77–81 correctly got 503 Busy); /me stayed fast (max_concurrent=4: median 274µs p95 668µs; =8: median 278µs p95 1.46ms), RSS bounded ~168MB. As SEC-9 documents.

H-403 / B-6 — AddressLimit::suggested protects nothing for PasswordChange and EmailChange (address:None): limit_address let 1000/1000 through; account path limits 10/1000. Documented (limit by user ID) but the constructor silently does nothing — easy to use unsafely. Low. All other actions limit correctly.

H-404 in-memory limiter — SAFE. 1,000,000 keys → len stayed 100,000, RSS flat (33→32MB). Used-up key survived the flood; half-used kept its 5; only barely-used keys forgotten — exactly the documented "what is left". Quota extremes (0, u32::MAX, Duration::MAX, 1ns) never panicked. Note: Quota::new(count>=2, Duration::MAX) lets everything through (saturation); misconfiguration, harmless.

H-405 X-Forwarded-For — SAFE. Every spoof resolved to the real client or safely fell back to the proxy IP (never attacker-chosen). Not-parsed-so-fall-back-safely: bracketed IPv6 without port, scoped fe80::1%eth0, leading-zero octets, quoted value. 40,000 hops in 26ms. Config quirk: TrustedProxies accepts "10.0.0.0/+8" and "/08" (operator-supplied, low). Informational: a proxy writing bracketed-IPv6-without-port mis-attributes to itself (availability, not spoof).

H-406 many rows per user — informational. find_authorized_session loads ALL roles+claims every request (nothing cached, by design). 5000 claims = 27–45ms/request vs ~0.1–1ms baseline; cost scales unbounded with grants. list_sessions capped at 1000 (good). confirm_email with 4000 open tokens deletes one-by-one (0.33–2.5s) but a concurrent user's sign-ins kept flowing. delete_expired_tokens 4002 rows 0.37–1.5s batched. Host-controlled (no self-service claims), so informational.

H-407 panics/overflow/disproportion — mostly SAFE. Options at u64::MAX/i64::MAX/0 never panicked (saturating arithmetic). Sign-in does NOT apply max_length (policy is new-passwords-only), so a 1.9MB password is hashed and held in the queue — ~1.9MB per waiting sign-in; queue bounds count (max_waiting) but not bytes (256 waiting × 2MB ≈ 512MB). Host must cap body size (documented). normalize_role_name has no length cap: 2MB input = 1.05s on the async thread (combining marks superlinear); find_by_name/find_by_email are safe (capped at 4096). Low/informational.

H-408 web-without-mfa two-factor user — SAFE. issue_session checks two_factor_enabled regardless of the mfa feature (check is in sign_in_manager, not gated). A two-factor user cannot get a session via create_session, create_session_with (incl. forged SecondFactor method), or by update turning the flag off (all NotAllowed). Fails closed.

H-409 supply chain — clean. cargo audit --no-fetch: 0 vulns (222 deps, advisory-db 2026-12-04); --deny warnings clean; performance/ clean. Cargo.lock fully check-summed, all crates.io (no git deps). build.rs is one rerun-if-changed. Informational: CI actions pinned by tag not SHA (checkout@v4, rust-cache@v2, install-action@v2); permissions: contents: read is minimal. CI gaps: FEATURE_SETS never tests postgres/mysql with a single optional feature; CI doesn't run the uncommitted tree. Package still ships identity.db, .claude/, CLAUDE.md, PR_DESCRIPTION.md (REL-2, known).

H-410 examples/README — Low. The src/web/limit.rs module doc example (a doctest) creates `let limiter = Limiter::default()` INSIDE the handler, so acquire_account counts nothing: doc_example_to_the_letter got 100/100 attempts through (expected 20). Comment says "take it from the state" but the compiled snippet does the wrong thing. examples/browser_app.rs and the README quick start are correct.

Serde foot-gun (Low). IdentityOptions uses #[serde(default)] without deny_unknown_fields: misspelled security keys are silently dropped → default. {"sign_in":{"require_confirmed_mail":true}}, {"hashing":{"max_concurent":2}}, Argon2Options {"memory_kb":65536} all parse to the default silently. A typo in require_confirmed_email silently disables confirmation. Suggest deny_unknown_fields.

CSRF body buffering (Low). The CSRF form check calls to_bytes(body, 2 MiB) directly, ignoring the host's smaller DefaultBodyLimit (host limit 1 KiB → still read 1024 KB before refusing). Reachable only by an authenticated user (valid session+origin, form POST), bounded at 2MB/request; multipart refused without buffering; a never-ending body ties the request up until 2MB or the host-required timeout.

=== ATTACKS STOPPED ===
Hash-queue place leak on cancel/panic — permits in Place — 250 rounds + 40 panics, SQLite/PG/MySQL.
Password change undone by overlapping cancel — atomic stamp-checked UPDATE — 250 rounds, SQLite/PG.
Sign-in flood blocking /me — max_concurrent + Busy — 145×2, SQLite.
XFF spoof — right-to-left trusted-hop parse — 15 vectors + 40k hops.
Two-factor user getting a session — issue_session flag check — SQLite all-features.

=== FALSE POSITIVES ===
rt401_consequences/rt401_over_http "failed" with PoolTimedOut — that is RT-401 manifesting (pool exhausted) but asserts panicked before clean output; rt402_pool_diagnosis is the clean isolating repro.

=== NOT TESTED / TEST-SUITE GAPS ===
- RT-401 on a production-sized MySQL pool and with an app-level request timeout; whether a poisoned connection silently runs a LATER borrower's writes inside the leftover transaction (the Postgres fix comment describes exactly this) — I observed starvation, not cross-request leakage, so the data-integrity variant is plausible but unproven here.
- A dedicated --features sqlite,web (no mfa) binary — H-408 verified by code + all-features run instead.
- Redis limiter, real multi-instance clocks, Windows/MariaDB.
- Suite gaps: no test covers cancellation of a transactional store call on MySQL (only the hashing path and SQLite/PG races are covered); no test asserts the doc rate-limit example actually limits; no deny_unknown_fields test.
