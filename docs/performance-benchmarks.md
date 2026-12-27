# Performance benchmarks

How the crate was measured, what came out, and what to set. The reasons are in the [performance audit](performance-audit.md).

**These numbers are for comparing two versions on one machine.** They are no promise for yours, and no comparison with ASP.NET Core Identity or anything else.

## Method

`performance/` is a crate of its own. It is not published, and the library does not depend on it.

```bash
cd performance
cargo run --release -- "sqlite:///tmp/bench.db?mode=rwc"
cargo run --release -- postgres://user:password@localhost/empty_database
cargo run --release -- mysql://user:password@localhost/empty_database
```

**Give it an empty database: it fills it with users.** Without a URL it measures only what needs none. Results are lines with tabs; the flood of sign-ins is reported on the error output.

| Option | Meaning |
| --- | --- |
| `--seconds N`, `--rounds N` | How long one round takes, and how many. The middle one is reported |
| `--only TEXT` | Only measurements whose name contains it. Can be repeated |
| `--label NAME` | First column, to tell two versions apart |
| `--hashes N` | `HashingOptions::max_concurrent` |
| `--connections N`, `--no-ping` | Size of the pool; no check of a connection before use |

To compare two versions, build both and run them **in turn**, in short pairs. The machine used changed its speed by half within minutes, and runs one after the other showed differences of 2 times in code that was the same.

**Machine:** Apple M1, 8 cores, 16 GB, macOS, with other programs running. PostgreSQL 17 and MySQL 8.4 in a virtual machine with 2 cores and 2 GB on the same computer. Rust release build, 10 connections, default hashing settings. 26 and 27 December 2026.

## Before and after

Seven pairs of runs in turn, each of 0.25 seconds per line. The factor is the middle one of the seven pairs, with the lowest and highest. "Before" is `7c697ff`.

| Requests a second | Clients | Before | After | Factor |
| --- | --- | --- | --- | --- |
| **Session check, SQLite** | 1 | 4,831 | 11,600 | **2.42** (2.36 to 2.93) |
| | 10 | 2,787 | 7,201 | **2.59** (2.21 to 3.06) |
| | 100 | 3,050 | 7,238 | **2.38** (0.89 to 3.02) |
| **Session check, PostgreSQL** | 1 | 301 | 744 | **2.57** (2.23 to 3.33) |
| | 10 | 1,308 | 3,187 | **2.59** (2.06 to 2.78) |
| | 100 | 1,287 | 2,795 | **2.39** (1.94 to 4.95) |
| **Session check, MySQL** | 1 | 245 | 650 | **2.42** (1.91 to 2.95) |
| | 10 | 1,137 | 2,916 | **2.44** (1.32 to 2.81) |
| | 100 | 1,009 | 2,408 | **2.35** (1.51 to 3.24) |
| **Unknown token, SQLite** | 10 | 4,984 | 59,671 | **11.85** (7.49 to 12.61) |
| Unknown token, PostgreSQL | 10 | 3,895 | 3,622 | 0.90 (0.62 to 1.69), no clear change |
| Unknown token, MySQL | 10 | 3,237 | 3,062 | 0.99 (0.79 to 1.62), no change |
| Create a session, SQLite | 1 | 1,335 | 1,337 | 1.00, not changed |
| Create a session, PostgreSQL | 1 | 415 | 517 | 1.05, not changed |
| Create a session, MySQL | 1 | 315 | 287 | 0.91, not changed |

| Session check, time in µs | Clients | p50 before | after | p99 before | after |
| --- | --- | --- | --- | --- | --- |
| SQLite | 1 | 205 | 84 | 241 | 108 |
| SQLite | 10 | 3,426 | 1,293 | 9,551 | 4,201 |
| PostgreSQL | 1 | 3,238 | 1,150 | 6,084 | 4,697 |
| PostgreSQL | 10 | 7,504 | 2,900 | 11,719 | 7,254 |
| MySQL | 1 | 3,565 | 1,324 | 7,217 | 4,684 |
| MySQL | 10 | 8,322 | 3,224 | 13,873 | 8,179 |

One check makes 1 instead of 3 statements, and 123 instead of 150 allocations on PostgreSQL, 225 instead of 398 on MySQL, 136 instead of 174 on SQLite.

**Sign-in, registration and changing a password are not faster.** The hash decides their time, and it was not touched.

## Before and after the security fixes

27 December 2026, with the fixes of the [red-team exercise](security/red-team/REMEDIATION_LOG.md). Pairs in turn on the same machine and servers. Five pairs of 0.25 seconds for all 91 lines, then eight pairs of 1 second for these, because three lines had looked slower. They did not again.

| Requests a second | Clients | Before | After | Factor | p99 before, µs | p99 after |
| --- | --- | --- | --- | --- | --- | --- |
| Session check, SQLite | 1 | 19,136 | 20,094 | 1.04 (1.03 to 1.09) | 80 | 64 |
| | 10 | 9,764 | 9,828 | 1.00 (0.86 to 1.12) | 2,267 | 2,292 |
| Session check, PostgreSQL | 1 | 1,057 | 1,070 | 1.01 (0.97 to 1.03) | 2,086 | 1,851 |
| | 10 | 5,218 | 5,140 | 1.00 (0.91 to 1.05) | 3,248 | 3,535 |
| Session check, MySQL | 1 | 719 | 689 | 0.95 (0.85 to 1.38) | 2,956 | 3,172 |
| | 10 | 2,790 | 2,796 | 1.00 (0.81 to 1.28) | 7,364 | 6,620 |
| Create and revoke, SQLite | 10 | 804 | 872 | 1.10 (0.88 to 1.16) | 279,852 | 271,550 |
| Create and revoke, PostgreSQL | 10 | 1,700 | 1,800 | 1.01 (0.93 to 1.46) | 10,497 | 10,082 |
| Create and revoke, MySQL | 10 | 944 | 954 | 1.03 (0.70 to 1.09) | 21,818 | 21,963 |

A difference below about 10% cannot be seen this way. The number of statements and the memory at the peak did not change, and there were no errors. In a flood of 600 sign-ins, 264 were answered and 336 refused at once, as before.

**One thing does cost time:** on MySQL, a client that hangs up costs a new connection ([DB-19](database-design.md)).

## Baseline

Before the changes, on a quieter machine than in the comparison above: do not read the two against each other. Three rounds of 0.5 seconds; time is p50 / p95 / p99.

| Operation | Clients | SQLite: per second, ms | PostgreSQL | MySQL |
| --- | --- | --- | --- | --- |
| Sign-in, right password | 1 | 62, 14.7 / 22.2 / 26.4 | 43, 24.3 / 29.0 / 32.2 | 46, 21.1 / 23.9 / 35.4 |
| | 8 | 204, 36 / 63 / 78 | 165, 48 / 70 / 74 | 184, 42 / 54 / 62 |
| | 32 | 213, 140 / 175 / 225 | 168, 177 / 271 / 291 | 201, 156 / 194 / 213 |
| Wrong password | 1 | 61, 15.8 / 17.2 / 36.2 | 42, 23.3 / 26.6 / 34.8 | 40, 25.4 / 28.1 / 35.4 |
| Unknown user | 1 | 63, 15.4 / 17.6 / 19.6 | 31, 27.1 / 59.9 / 65.9 | 39, 25.3 / 28.5 / 36.8 |
| Locked user | 1 | 63, 15.4 / 17.2 / 19.1 | 36, 29.3 / 31.8 / 32.7 | 42, 23.1 / 32.1 / 33.4 |
| Register | 8 | 184, 41 / 65 / 74 | 181, 40 / 61 / 88 | 134, 56 / 78 / 86 |
| Confirm the password | 8 | 173, 31 / 148 / 180 | 164, 48 / 61 / 64 | 126, 58 / 87 / 99 |
| Change the password | 8 | 103, 73 / 104 / 114 | 93, 82 / 106 / 118 | 78, 90 / 146 / 148 |
| User by ID | 10 | 62,587, 0.14 / 0.30 / 0.40 | 6,301, 1.5 / 2.2 / 3.0 | 5,297, 1.8 / 2.7 / 4.0 |
| User by name | 10 | 57,844, 0.15 / 0.31 / 0.45 | 6,006, 1.6 / 2.2 / 2.6 | 5,055, 1.8 / 3.0 / 4.1 |
| User by email | 10 | 56,056, 0.16 / 0.30 / 0.39 | 5,093, 1.8 / 3.0 / 3.8 | 4,220, 2.2 / 3.8 / 6.7 |
| Role names | 10 | 19,353, 0.42 / 1.1 / 2.6 | 4,230, 1.7 / 5.1 / 13.9 | 5,216, 1.8 / 2.7 / 4.0 |
| Claims | 10 | 39,040, 0.22 / 0.51 / 0.80 | 5,009, 1.8 / 3.4 / 4.5 | 4,743, 2.0 / 3.1 / 4.1 |

The four ways to be refused or accepted differ less than the noise of these runs. That is **no proof** that a patient observer cannot tell them apart: see [SEC-3](security-model.md).

| Without a database | Time | Allocations |
| --- | --- | --- |
| Argon2id, default settings (19 MiB, 2 passes) | 14.5 ms to hash or to check | 19.9 MB |
| bcrypt, cost 12 | 240 ms | |
| Axum route without the crate | 0.8 µs | 15 |
| Middleware, no token | 1.0 µs | 21 |
| Middleware with a session, database left out | 1.8 µs | 44 |
| The same with `AuthenticatedUser` | 2.4 µs | 64 |
| Policy for a claim, a role | 2.1 µs, 3.0 µs | 53, 61 |

## A flood of sign-ins

All start at once; the defaults are 8 hashes at a time and 256 waiting. SQLite, before the changes. The changes do not touch this path.

| Sign-ins | Answered | `Busy` | Last `Busy` after | Last answer after | Peak memory | Timer late, p99 |
| --- | --- | --- | --- | --- | --- | --- |
| 50 | 50 | 0 | | 0.3 s | 152 MiB | 12 ms |
| 300 | 264 | 36 | 5 ms | 1.4 s | 153 MiB | 6 ms |
| 600 | 264 | 336 | 4 ms | 1.4 s | 153 MiB | 8 ms |
| 2,000 | 264 | 1,736 | 13 ms | 1.9 s | 154 MiB | 6 ms |

Exactly `max_concurrent + max_waiting` get an answer, memory is `max_concurrent` times 19 MiB, and nothing fails in another way. PostgreSQL and MySQL gave the same counts.

After the changes, on all three databases: again 264 answered, the rest `Busy` within 10 ms, 153 to 156 MiB. The last answer came after 2.2 to 2.5 seconds, because the computer hashed more slowly at that time. The hashing code is the same.

Fewer hashes at a time, 600 sign-ins, PostgreSQL on the same computer:

| `max_concurrent` | Last answer after | Peak memory | Session checks meanwhile, p50 / p99 |
| --- | --- | --- | --- |
| 8 (default here) | 1.5 s | 155 MiB | 75 / 1,227 ms |
| 6 | 1.4 s | 117 MiB | 25 / 816 ms |
| 4 | 1.6 s | 79 MiB | 9 / 41 ms |
| 2 | 2.6 s | 41 MiB | 4 / 15 ms |

## What to set

### Hashing

- **`max_concurrent`:** the cores, if the machine does little else. **Half of them** if it also serves other requests or runs the database. In a container, count what it may use.
- **Memory to reserve:** `max_concurrent` × 19 MiB with the defaults, for each manager that was not cloned from another.
- **`max_waiting`:** the last one waits about `max_waiting` ÷ sign-ins a second. Here 256 ÷ 190 = 1.4 seconds. Keep it below the host's timeout. A request that is dropped while it waits gives its place back; one that is being hashed keeps it until the hash is done.
- Answer `Busy` with 503 and let the client wait. Limit sign-ins per address with [rate limits](rate-limiting-design.md), before this limit is needed.
- **Do not lower the Argon2 settings for speed.** Weaker ones than recommended are refused anyway.

### SQLx pool

- The crate holds no connection while it hashes, so sign-ins do not need a large pool. Ten connections served 100 clients here with 2,800 checks a second; more did not help while the processor was the limit.
- `max_connections` of all instances together must stay below what the server allows.
- Set `acquire_timeout` (30 seconds unless changed) below the timeout of a request.
- `test_before_acquire(false)` saves a round trip per statement. The first request after a connection was lost then fails.
- **SQLite:** `journal_mode(SqliteJournalMode::Wal)`. A writer waits up to 5 seconds for another (`busy_timeout`). Back up with `VACUUM INTO` or the backup command, not by copying the file.

| SQLite, sessions created a second | 1 client | 10 clients |
| --- | --- | --- |
| Default journal | 1,322 | 823 |
| WAL | 4,910 | 3,979 |

### Tokio

- Use the runtime with several threads. Hashing takes at most `max_concurrent` of the blocking threads; the default limit of 512 needs no change.
- On shutdown, a hash that runs is finished first, which takes milliseconds.

### Axum and Tower

- Put `TimeoutLayer` around the whole router. A dropped request leaves no change half done: each is one statement or one transaction. A wrong password whose request is dropped before the answer is not counted, but its sender learns nothing either.
- `DefaultBodyLimit` and a load shedding layer belong to the host, too.
- Put the session middleware only around routes that need it: a request without a token costs next to nothing, one with a token a statement.
- Order, from the outside: timeout, rate limit by address, session, `authorize`.
- Use `axum::serve` with `with_graceful_shutdown`. TLS and HTTP/2 are for the proxy or for Hyper.

## What limits it now

1. **The hash**, for everything with a password. On purpose.
2. **The round trip to the database**, for everything with a session.
3. **Locks in SQLite and SQLx**, with several clients on SQLite: ten together get fewer answers than one alone.
4. **The disk**, for writing on SQLite without WAL.
