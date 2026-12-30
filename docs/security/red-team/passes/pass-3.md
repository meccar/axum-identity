> The attacker's report of pass 3, word for word, 27 December 2026. Its IDs and severities are those of the attacker. [The combined report](../RED_TEAM_REPORT.md) says what was checked again, and what was corrected.

## Red-team PASS 3 (authorization, object ownership, databases/storage) — report

Worked in the private copy `/private/tmp/claude-501/s/010939048902/scratchpad/rt/a3`, PoCs in `tests/redteam_p3/*.rs` with per-backend binaries `tests/redteam_{sqlite,postgres,mysql}.rs`. Ran against the local SQLite, PostgreSQL 17 and MySQL 8.4 from `env.sh`. Nothing in the repo changed.

### RT-301 — MySQL: a cancelled transaction `BEGIN` poisons a pooled connection; a later "successful" write is silently rolled back (H-307)
- **Severity:** Medium. **Confidence:** High (mechanism), High (symptom reproduced).
- **Component:** `sqlx-mysql 0.9.1` `transaction.rs::begin` (increments `transaction_depth` *after* the `BEGIN` round-trip, so `start_rollback`/drop guard is a no-op if cancelled mid-BEGIN). PostgreSQL's `begin` claims the depth *before* the await precisely to avoid this and its code comments on the hazard; MySQL has no such guard. The crate relies on transactions in many security paths: `update_user_and_session` (`src/infra/stores/session_store.rs`), `confirm_contact`/`delete_expired_tokens` (`security_token_store.rs`), `confirm_authenticator`/`set_pending_secret`/`remove_two_factor`/`replace_recovery_codes`/`complete_challenge` (`two_factor_store.rs`), `insert_many`/`bulk_*` (`base_store.rs`).
- **Attacker/preconditions:** Axum drops a handler future when the client disconnects. If a request that opens a transaction is cancelled at the BEGIN point on MySQL, its connection returns to the pool still in a transaction. The **next** request to borrow that connection has all its writes run inside the orphan transaction and rolled back on the next reset — while the API returns success. Needs a small/contended pool and precise timing; it also corrupts the attacker's own connection.
- **Impact:** A sign-out, `revoke_session`, password change, or email/phone confirmation can report success yet not persist — i.e. a revocation or sign-out can be silently dropped on MySQL. Breaks the documented "writes are atomic / fail closed" guarantee for MySQL.
- **Evidence (deterministic):** `tests/redteam_p3/mysql_only.rs::a_cancelled_begin_poisons_a_pooled_connection`, run `cargo test --all-features --test redteam_mysql mysql_only -- --nocapture --test-threads=1` →
  `polls=3: INSERT reported success but another connection does not see it` / `RESULT: lost-writes 1/23`.
  A second, crate-level demonstration: `tests/redteam_p3/cancel.rs::sign_out_after_a_stranger_hung_up` on MySQL printed `polls=6: sign-out returned Ok(true), session still ALIVE elsewhere` and `after the instance stopped the session is alive=true` (also intermittent `Err(Elapsed)`/`PoolTimedOut` where the cancelled future instead left the connection checked out). Both are **MySQL-only**: the same two tests pass clean on SQLite and PostgreSQL (`RESULT ... lost=0 / stale=0`).
- **Expected vs observed:** Expected — a dropped request never commits and leaves no trace; the next request runs on a clean connection. Observed on MySQL — the next request's committed-looking write is lost.
- **Library vs host:** Root cause is an SQLx MySQL defect, but the crate is the thing that opens these transactions and asserts MySQL safety (`docs/security-model.md` §"Why no explicit transaction… is needed", `docs/database-design.md` matrix all-✅). Suggested fixes: pin/patch SQLx or wrap transaction starts so a MySQL connection that may be mid-BEGIN is closed rather than returned (e.g. `close_on_drop` around transactional sections), and document the MySQL pool hazard. Needs a regression test that cancels a transactional manager call on MySQL and checks the next write persists.

### RT-302 — `Repository::update` and `bulk_upsert` silently move an external login (and reset tokens) to another user (H-303)
- **Severity:** Low (library defect / host-trap). **Confidence:** High. **Backends:** all three.
- **Component:** `src/core/entities/user_login.rs` (user_id is not in the key), `base_store.rs` update/upsert.
- **Impact:** A host that passes a request-supplied `UserLogin` (or `UserRole`/`UserClaim`) into the generic `Repository::update`/`bulk_upsert` hands the external identity — and thus sign-in-as — to an arbitrary user id. The doc-comment on `UserLogin` and the `TUserLoginManager` trait warn of this, and `add_login` is the safe path, but the generic `Repository` surface is public and inviting.
- **Evidence:** `tests/redteam_p3/objects.rs::update_moves_a_login_to_another_user` → on every backend `update login -> Ok(())` and `bulk_upsert login -> Ok(1)` flip the stored `user_id` between alice and bob.
- **Library vs host:** Host responsibility, but an API most hosts could misuse → recorded against the library as Low. Suggested: keep the warnings; consider making `Repository` for these composite-key entities harder to reach from request data, or a note in the README "Extending" section.

### Controls that held (ran, did not confirm the hypothesis)
| ID | Hypothesis | Why not confirmed | Rounds / DBs |
| --- | --- | --- | --- |
| H-303 | `set_token` reaches another user's token | Key includes `user_id`; alice/bob tokens stayed isolated | `objects.rs::set_token_cannot_reach_another_users_token`, all 3 |
| H-307 | Dropped transaction leaves half a change on SQLite/PostgreSQL | `cancel.rs` both tests `lost=0 stale=0` | 10–14 rounds, SQLite+PG |
| H-306 | Revoked role survives a concurrent hang-up | `revocation_seen_after_a_hang_up` stale=0 on SQLite/PG (MySQL hit RT-301's pool-timeout, not stale grants) | SQLite, PG |

### Settled by reading + existing suite (not separately re-run)
- **H-301 (Policy/ID type):** `src/core/authorization.rs` — `Policy` is a closure returning `bool`; `and`/`or` compose correctly; `second_factor`/`authenticated_within` fail closed when the session lacks methods/time; `authorize` returns 401 when nobody is signed in, 403 on refusal (`src/web/auth.rs`). A mismatched `TId` in `AuthenticatedUser`/`authorize` yields 401 for every request (documented) — fail-closed, not a bypass. No "empty policy grants".
- **H-302 (case/space/Unicode roles & users):** `normalize_role_name`/`normalize` never map a non-ASCII char to ASCII; `find_role_names`/`find_authorized_session` drop roles whose `normalized_name` ≠ `normalize(name)` (`authorization_store.rs::has_own_name`); MySQL columns are `utf8mb4_0900_bin`. Covered by `tests/contract/{roles,normalization,memberships}.rs` and `a_lookalike_or_unchecked_role_grants_nothing`.
- **H-304 (unbound text: ORDER BY / identifiers / conflict columns):** `find_page` routes the sort column through `checked_column` + `DB::quote`; LIMIT/OFFSET are `u64`; `bulk_upsert` rejects conflict columns that aren't a declared unique key. Only constants, quoted-checked identifiers and integers are formatted into SQL. `tests/contract/roles.rs::unknown_sort_columns_are_rejected`.
- **H-305 (bulk_upsert collides through another unique key / duplicate key mid-batch):** `base_store.rs` `UpsertCollision` + MySQL `IF(... )` guard; `check_distinct` rejects a repeated key. `tests/contract/bulk.rs`, `integrity.rs::an_upsert_never_overwrites_a_row_found_through_another_key`.
- **H-308 (custom store following only trait docs):** the `find_in_three_queries` default and the `SessionStore: SecurityTokenStore: UserAccountStore` supertrait chain force the required checks to compile; trait docs state the atomicity contract. No gap found.
- **H-309 (DB errors to the client):** `src/web/error.rs` maps `Store(_)`/`PasswordHash(_)`/`SecretProtection(_)` to a fixed `500 "internal server error"` with no detail; secrets redacted in `Debug` (`NewSession`, `PasswordReset`, etc. tests). Error text/personal data does not reach the client.
- **Null chars / text limits / i64 & page bounds (parts of H-304):** `check_texts` rejects NUL and over-limit text uniformly; `find_one_by_text`/`find_by_login`/`revoke_session_by_id` short-circuit NUL; `PageRequest` clamps page size to `MAX_PER_PAGE` and caps offset at `i64::MAX>>1`. `tests/contract/limits.rs`.
- **Migrations (H-306 schema):** `is_current` read-only fast path is sound (records never removed); MySQL partial-migration returns `PartiallyApplied`; `tests/contract/migrations.rs` covers concurrent/interrupted/cancelled migrations and the MySQL manual-repair path.

### Not tested / gaps
- RT-301 under a real Axum server with client disconnects and a production pool size (only future-cancellation + 1-connection pool here); non-default isolation levels (PG `REPEATABLE READ`, MySQL `SERIALIZABLE`); MariaDB; `found_rows(false)` beyond the one existing `tests/mysql.rs` case.
- Could not make RT-301 reliably *aim* at a specific victim; it is intermittent and self-damaging, which bounds its severity.

### Test-suite gaps noticed
- No test cancels a transactional manager call on MySQL and checks the next write persists (RT-301).
- No negative test asserting that `Repository::update`/`bulk_upsert` must not be fed request-derived `UserLogin`/`UserRole`/`UserClaim` (RT-302) — only prose warnings.

