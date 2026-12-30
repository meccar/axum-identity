# Performance audit (P-01)

What costs time and memory, what can be exhausted, and what was changed. Read on 26 December 2026 at `7c697ff`; the changes are on top of it. Numbers and how to repeat them: [performance-benchmarks.md](performance-benchmarks.md).

**Result:** the crate had one real defect in its hot path (P-1 with P-2, fixed). Everything else that is slow is slow on purpose (hashing) or belongs to the host (pool, journal mode, timeouts).

## Architecture and hot paths

The crate brings no server, runtime or pool: it takes the host's `sqlx::Pool`, and hashes on the blocking threads of the host's Tokio.

| Path | How often | Work |
| --- | --- | --- |
| `web::auth` → `SignInManager::authenticate_session` | Every request with a session | 1 statement (3 before) |
| The same with an idle limit | At most once per tenth of the limit | 1 write more |
| `authorize`, `AuthenticatedUser` | Every guarded request | Memory only |
| Rate limit | Every limited request | Memory only, under a lock of one part of the table |
| `authenticate` | Sign-in | 1 hash; 2 statements if right, 3 if refused, whatever the reason |
| `create_session` | After sign-in | 2 statements |
| `confirm_password`, `change_password` | Seldom | 1 or 2 hashes; 4 statements on SQLite, 5 on PostgreSQL, 6 on MySQL |

## What already protects against exhaustion

| Protection | Where | Test |
| --- | --- | --- |
| At most `max_concurrent` hashes at once | `HashingPool::run_at`, `src/services/identity/hashing.rs:70` | `hardening::only_so_many_passwords_are_hashed_at_once` |
| At most `max_waiting` more wait; the next gets `Busy` at once, whether or not the user exists | `HashingPool::enter`, `hashing.rs:53` | `hardening::a_full_queue_refuses_known_and_unknown_users_alike` |
| A request that hangs up keeps its place until its hash ends | The blocking job owns the permit, `hashing.rs:86` | `hardening::an_abandoned_request_keeps_its_place_until_its_hash_is_done` |
| Hashing never runs on an async thread or while holding a connection | All managers | `hardening::no_operation_hashes_on_the_async_thread_or_holds_a_connection` |
| Names over 4096 bytes are not looked up | `LONGEST_LOOKUP`, `src/core/normalization.rs:13` | `limits::a_very_long_name_is_unknown_and_costs_little` |
| Forms with a CSRF token are read up to 2 MiB | `MAX_FORM`, `src/web/csrf.rs:27` | |
| Clean-up in batches of 500 | `CLEAN_UP_BATCH`, `src/infra/stores/security_token_store.rs` | |

## Findings

| ID | Severity | Finding | State |
| --- | --- | --- | --- |
| P-1 | High | Session checks on SQLite got slower in total with more clients | Fixed |
| P-2 | Medium | Three round trips for each request with a session | Fixed |
| P-3 | Medium | With the defaults, a flood of sign-ins takes all cores and slows other requests | Documented, a decision for the host |
| P-4 | Medium | Creating sessions on SQLite waits for the disk | Documented, the host's setting |
| P-5 | Low | One round trip more for each statement, from SQLx's connection check | Documented, the host's setting |
| P-6 | Low | Normalizing ASCII names took the way for all of Unicode | Fixed |
| P-7 | Informational | `Principal` is copied for each extractor | Left: too small to matter |
| P-8 | Informational | Each hash allocates its 19 MiB anew | Left |
| P-9 | Informational | Expired tokens are not limited in number per user | Left, see the [security model](security-model.md#rows-that-wait-for-cleanup) |

No finding is critical.

### P-1: SQLite prepared statements again on every use (fixed)

- **Where:** every statement that joins `security_tokens` and `user_accounts`: `push_token` and `push_live` in `src/infra/stores/security_token_store.rs`.
- **Evidence:** 7,734 checks a second with one client, 4,432 with ten, and ten times the CPU time per check. A profile showed the threads in `sqlite3Reprepare`, waiting for a lock.
- **Cause, reproduced with the SQLite library that is linked, without this crate:** SQLite notes which bound values its planner looked at. SQLx clears the values after each use (`sqlx-sqlite` 0.9.1, `src/connection/execute.rs:86`), and `sqlite3_clear_bindings` then marks the statement as outdated. SQLite prepares it again the next time, under a lock of the whole process. A lookup by primary key in a single table is not affected, a join is.
- **Fix:** `push_value` writes `(SELECT ?)` instead of `?`, on SQLite only. The planner does not look into it. The rows found are the same.
- **Effect:** together with P-2, 2.4 to 2.6 times as many checks a second. An unknown token, which P-2 does not change: **11.9 times**.
- **Security:** none in what is accepted. Before, a stream of random tokens cost the server 12 times as much.
- **Not fixed by it:** ten clients still do not get more than one does (about 7,200 against 11,600 a second). What is left are locks inside SQLite and SQLx.

### P-2: Three queries for each request (fixed)

- **Where:** `SignInManager::authenticate_session`, `src/services/identity/sign_in_manager.rs`. It asked for the session, the roles and the claims one after the other.
- **Fix:** `AuthorizationStore::find_authorized_session` reads all of it in one statement. It is an addition to a public trait with a default that does what was done before, so custom stores keep working.
- **Effect:** 2.4 to 2.6 times as many checks on PostgreSQL and 2.4 times on MySQL, where round trips decide.
- **Security:** nothing is cached. Each request still reads the session, stamp, lockout, roles and claims anew, and now all as of the same moment: before, a role could change between the queries. Tests: `issued_sessions::one_statement_finds_what_the_separate_queries_find`, and `owner` in the same file now asks both ways in every test and requires the same answer. `tests/statements.rs` asserts that it stays one statement, and `three_queries_find_the_same_as_one` that the default for custom stores accepts and finds the same. A separate review of this change found no request that is let through and was refused before.
- **Cost:** a token that has expired but is still stored now costs as much as a live one, because its roles and claims are read too.

### P-3: Sign-ins can take the whole machine

- **Where:** `HashingOptions::max_concurrent`, `src/core/config.rs:218`. The default is the number of cores.
- **Evidence:** 600 sign-ins at once with PostgreSQL on the same machine: with 8 hashes at a time, the slowest 1% of session checks took 1,227 ms; with 4, 41 ms. All accepted sign-ins were done after 1.5 and 1.6 seconds, and the memory was 155 and 79 MiB.
- **Not changed**, because a different default changes how many can sign in on machines that do nothing else. **Recommended:** half the cores where the same machine also serves other requests or runs the database.
- `IdentityError::Busy`, answered with 503 and `Retry-After`, stays right: it comes within milliseconds, before any work, and says nothing about the user. 429 would blame the client.
- No option for a memory budget was added: it is `max_concurrent` times the memory of one hash. Hashes from an import use their own settings, up to the limits of the hasher.

### P-4 and P-5: Settings of the host's pool

- **SQLite journal:** in the default mode, writing a session waits for the disk several times and blocks readers. With WAL, 4,910 instead of 1,322 sessions a second with one client, 3,979 instead of 823 with ten. The crate does not own the connections, and WAL changes how backups have to be made (three files), so it is advice, not code.
- **Connection check:** SQLx asks a connection whether it works before each use (`test_before_acquire`). Without it, looking up a user on PostgreSQL took 1,051 instead of 1,522 µs. Without it, the first request after a lost connection fails.

### P-6: ASCII names (fixed)

`normalize` went through Unicode normalization and upper-casing for every text. ASCII now takes one step with the same result: 0.05 instead of 0.5 to 0.9 µs. A role check with three roles: 0.24 instead of 0.9 to 1.6 µs. **No request gets noticeably faster from it.** It is kept because it is three lines.

### P-7 and P-8: Not worth changing

- Copying a `Principal` with roles and claims takes 0.5 µs, and a request about 1,000 µs with PostgreSQL. An `Arc` inside would change nothing one can measure.
- Reusing the 19 MiB would keep them allocated while nobody signs in, and hold what is left of passwords longer. The hash itself takes 15 ms. Not tried.

## Tokio

No `block_on`, sleep, spawned task or channel in `src`, and no lock held over an `await`. The only blocking work is hashing, on `spawn_blocking`. The only `std` lock is in the rate limiter in memory (`src/core/rate_limit.rs:290`), split into parts and held for a lookup in a map. During the flood of P-3, a 1 ms timer was at most 13 ms late in 99% of cases.

## Utilities considered

| Utility | Decision |
| --- | --- |
| Timeouts, load shedding, body limits, compression | Tower and Axum have them. [How to combine them](performance-benchmarks.md#axum-and-tower) |
| Cache for sessions or roles | **No.** A revoked session would go on working. It would save about 1 ms |
| Counters for the hashing queue | No. The host sees `IdentityError::Busy`, and can time `authenticate` itself |
| A log or metrics dependency | No. The crate writes no log, so it cannot write a secret there. SQLx logs statements with placeholders, not values (`secrets::secrets_do_not_reach_debug_output_or_logs`) |

## What was not measured

- A server under load over a real network, with a database on another machine.
- How long a request waits for a connection, on its own. It is part of the times with 100 clients on 10 connections.
- The time a hash waits in the queue, on its own. It is part of the answer times of the flood.
- Linux, and machines with other processors.
- Users with hundreds of roles or claims. All rows are read on every request, as before.
