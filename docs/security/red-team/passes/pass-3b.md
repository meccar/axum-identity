> The attacker's report of pass 3b, word for word, 27 December 2026. Its IDs and severities are those of the attacker. [The combined report](../RED_TEAM_REPORT.md) says what was checked again, and what was corrected.

# Pass 3b (rt/a3) — authorization & databases, attacked with running code on SQLite, PostgreSQL, MySQL

All PoCs run via the public API where possible. New tests: `tests/redteam_p3b/*.rs`, wired into `tests/redteam_p3b_{sqlite,postgres,mysql}.rs` (per-backend harness: isolation-level pools, FK-off pools, found_rows(false), schema fingerprints). Prior pass-3 PoCs in `tests/redteam_p3/*` reused/unchanged. Results: 23/23 pass on each of SQLite, PostgreSQL, MySQL. Commands:
`. rt/env.sh && cargo test --test redteam_p3b_<db> --features "<db> mfa" -- --test-threads=4 --nocapture`

The earlier "settled by reading" hypotheses (H-301/302/304/305/306/308/309) were re-attacked with code. **None turned into a new vulnerability**; the library held. The runs did confirm two documented misconfiguration caveats and three host-responsibility weaknesses worth restating. No Critical/High found.

## Confirmed findings

### F-1 (Low, host responsibility) — No ownership re-check on ID reuse; cascade relies entirely on DB foreign keys
`tests/redteam_p3b/recreate.rs`, `tests/redteam_p3b/names.rs`.
With FK enforcement ON (the test harness default), deleting a user cascades correctly and recreating the same ID revives nothing: sessions, roles, claims, logins, tokens, TOTP all gone (`RESULT recreate: nothing revived`, all 3 DBs). **But** with a host-supplied pool that disables FKs — SQLite `foreign_keys(false)` (note: SQLite's *default* is OFF unless the driver turns it on), MySQL `foreign_key_checks=0` — the cascade silently does nothing: `RESULT no_fk: rows left after deleting the user = 1`, and an orphan `user_roles` row can be inserted for a non-existent user. A later `authenticate_session` joins roles by `user_id`, so a recreated ID would inherit the orphaned grants. The library never re-checks membership ownership itself and `migrate()` never asserts FKs exist. Host responsibility (explicit misconfig), but SQLite's FK-off default makes it easy. Fix: document that SQLite hosts must enable `foreign_keys`, or have the library verify/ensure it.

### F-2 (Low→Medium, host responsibility) — `migrate()` silently tolerates a hand-weakened schema
`tests/redteam_p3b/schema.rs`, all backends.
Dropping `ix_user_accounts_normalized_user_name` (unique) or the FK `fk_user_roles_user`, then calling `migrate()` again, returns `Ok` with no warning (`library did NOT notice the missing index` / `… restore the FK`). The application-level duplicate check in `create()` still caught a sequential duplicate (`both duplicate creates: a=true b=false`), but that check is race-only; the DB unique index is the real guarantee and it is gone. Orphan membership insert then succeeds. Host responsibility, but worth a note: `migrate()` verifies only its own history table, not that the live schema still matches.

### F-3 (Informational, already documented) — Isolation stricter than default: counting may error; still fails closed
`tests/redteam_p3b/isolation.rs`. PostgreSQL `repeatable read`/`serializable`, MySQL `READ COMMITTED`/`SERIALIZABLE`.
Parallel wrong-password sign-ins: under PG repeatable-read some attempts return `IdentityError::Store(40001 "could not serialize access")` (`ok=17 errored=3`) instead of counting; the account still locked, and **a wrong password never returned `Success`** (fail-closed held). Reset-once held under every level (`single winner`, ≤1 winner; SQLite loses both to `SQLITE_BUSY`). This matches `docs/security-model.md:309`. The remaining risk: under stricter isolation lockout can under-count (guesses escape as 500s), weakening lockout without weakening the auth decision. Host-chosen; documented.

### F-4 (Informational, already documented) — MySQL `found_rows(false)` denies all sign-ins
`tests/redteam_p3b/isolation.rs`. With a pool built `.found_rows(false)`, even a fresh user's **first** correct-password sign-in fails: `r1=Err(ConcurrencyFailure) r2=Err(ConcurrencyFailure)`. `complete_sign_in`'s UPDATE changes no value → `rows_affected()==0` → retried 3× → `ConcurrencyFailure`. Total denial of service, but fail-closed (never a wrong accept). Matches the CLAUDE.md / security-model warning "keep found_rows on". Host-chosen misconfig.

### F-5 (Informational, already documented — SEC-4 remainder) — Raw DB errors carry row values; web layer does not
`tests/redteam_p3b/errors.rs`, all backends.
Through the web layer every `IdentityError::Store` becomes `(500, "internal server error")` — body clean on all three DBs. But the inner `sqlx::Error` leaks row data to anything that logs its `Display`/`Debug`: MySQL `Duplicate entry 'dup' for key 'user_accounts.PRIMARY'`, PostgreSQL Debug `detail: Some("Key (id)=(dup) already exists.")` (`mentions row id = true`); SQLite only names the column. `IdentityError::Display` wraps and re-exposes it. This is the documented SEC-4 remainder (host must log `code()`/`kind()` only). Library web responses are safe.

## Hypotheses not confirmed (attacked, library held)

| Area | What was tried | Result |
|---|---|---|
| H-301 policy/authorize | ID type differing between `authenticate::<UuidSignIn>` and `authorize::<String>`; `authorize` outside `authenticate`; two stacked `authorize`; nested `authenticate` layers of two tenants/ID types; `and`/`or` chains | All fail closed: mixed ID types → 401; authorize-outside → 401; both layers must allow → 403; `http.rs`, 3 DBs |
| H-302 roles/claims | role names with dotless-ı, Cyrillic а, NBSP, ZWSP, fullwidth, combining accents, comma, `\u{37e}`; claims with case/trailing-space/look-alike/ZWSP; empty & blank role names; nameless role (`name=NULL,normalized="ADMIN2"`); half-null claims | 147 refusals, 0 bypass; look-alikes never match a real role/claim; nameless/blank-named role grants nothing; `http.rs`, 3 DBs |
| H-303 ownership | `add_login` race, 30 rounds, 6 users → 1 winner each; rename-to-same-name race, 30 rounds → 1 winner, other gets `DuplicateUserName`; recreate-ID revival | 30/30 single winners both races; nothing revived (FK on) |
| H-304 SQL | hostile `order_by`/conflict columns (`"id; DROP"`, `""`, `"ID"`, non-columns); `page`/`per_page` at 0 and `u64::MAX` | All hostile columns refused (`ColumnNotFound`); pagination capped at 1000, offset saturates at i64::MAX, no overflow |
| H-305 bulk | collision through each unique key mid-batch and across the 200-row chunk border; duplicate conflict-key in batch | All-or-nothing held: 0 rows after a cross-chunk collision/duplicate; `bulk.rs`, 3 DBs |
| H-308 custom store | `CachingStore` wrapping the SQL store, implementing all traits literally and using the **default** `find_authorized_session` (3 queries) | Revocation and admin-lockout still take effect at once; `custom.rs` |
| IDs/keys look-alike | 9 twin IDs (case/space/ZWSP/NFC/NFD/Kelvin/fullwidth) as user ids, role ids, 81 token keys, 81 login keys: create both, look up, remove one, check the other | Every twin distinct on every DB; removing one leaves the other; `names.rs` |
| Null characters | `\0` in find_by_name/id, confirm, reset, delete, token/login lookups, revoke_session_by_id, authenticate_session, set_phone_number | Lookups return None/false (no spurious match); write paths reject `\0` cleanly (PG surfaces a Store error, others return false); no match to another row |

## Attacks stopped, by what (rounds / DBs)
- Session revocation / admin lockout through a literal custom store — stopped by the fresh 3-query default (`custom.rs`, 3 DBs).
- Cross-chunk partial bulk write — stopped by the chunk transaction (`bulk.rs`, 500-row batches, 3 DBs).
- add_login / rename collisions — stopped by DB unique index, 30 rounds each, 3 DBs.
- Wrong-password accept under serializable/read-committed — fail-closed, 20 parallel × 3 isolation levels × PG+MySQL.

## False positives (my test bugs, corrected)
- SQLite reset-once "0 winners" — SQLite single-writer `SQLITE_BUSY`, not a library defect; relaxed to "≤1 winner".
- `found_rows(false)`/stricter-isolation unwraps panicked — expected documented behaviour; tests now record rather than assert success.
- `SecretKeys::new` with an all-equal key → `WeakKey` — my key, fixed.

## Not tested / gaps
- MySQL migration interrupted after each statement (task 7) — not re-run; RT-301 cancelled-tx on MySQL excluded per instructions; the existing `tests/contract/migrations.rs` covers partial-apply and parallel migrators and passes.
- Two real authenticator apps, real reverse proxy, MariaDB, Windows — out of scope (BASELINE "cannot settle here").
- Timing/exhaustion (pass-4 territory) — not this pass.
- Test-suite gap noted: no negative test asserts behaviour under a hand-weakened schema (F-2) or FK-off pool (F-1); no test exercises non-default DB isolation or `found_rows(false)` (F-3/F-4) — all now covered by `redteam_p3b/{schema,recreate,isolation}.rs` which the remediation engineer can adopt as regressions.

Overall: the authorization and database surface fails closed under every ordering, look-alike, race, and odd-identifier attack tried. The only ways to weaken it require the host to disable FKs, drop an index, pick a non-default isolation level, or set `found_rows(false)` — each a documented host responsibility, each still fail-closed (denial, never wrongful accept). No library defect above Low.
