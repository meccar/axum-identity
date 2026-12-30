# Production release decision (P-02)

**Decision: PRE-RELEASE CANDIDATE.**

27 December 2026. No critical, high or medium finding is known to be open in the code. **That means none was found, not that there is none.** It is not "ready for controlled production", because [gates are open](#open-gates) that nobody can close from here.

## What was verified

| | |
| --- | --- |
| Commit | **None yet.** Based on `7c697ffe64c5a946fae1acbe0a0307848b55c14e`, with changes that are not committed |
| Code checksum | `7dad1c15a74f22a4193c8204358397e9b11ab161e652193ce07b7038114e033a`: sources, tests, examples, migrations, README, build and CI files. The same before and after the last run |
| CI on this code | **NOT TESTED.** The last green run is for `7c697ff`, without these changes |

The results below count for a release only if exactly this state is committed and CI passes on that commit. To compare, run:

```bash
git ls-files -co --exclude-standard -- src tests examples migrations Cargo.toml Cargo.lock build.rs makefile README.md .cargo rust-toolchain.toml .github | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256
```

## Results

macOS on Apple M1. PostgreSQL 17 and MySQL 8.4 were real servers in containers. `REQUIRE_DB_TESTS=1`, so a missing server fails the run. Nothing failed, was ignored, or was "NOT RUN".

| Features | Unit | SQLite | PostgreSQL | MySQL | Statement count | Documentation |
| --- | --- | --- | --- | --- | --- | --- |
| **All** | 84 | 337 | 321 | 327 | 1 | 24 + 7 that must not compile |
| Default | 74 | 287 | | | 1 | 9 + 7 |
| None | 51 | | | | | 5 + 7 |
| `sqlite`; with `web`, `bcrypt`, `mfa` | 57; 68, 63, 67 | 263; 285, 265, 305 | | | 1 each | 5; 9, 5, 6 (+ 7) |
| `postgres`; with `web`, `bcrypt`, `mfa` | 51; 62, 57, 61 | | 256; 277, 258, 298 | | | 5; 9, 5, 6 (+ 7) |
| `mysql`; with `web`, `bcrypt`, `mfa` | 51; 62, 57, 61 | | | 262; 283, 264, 304 | | 5; 9, 5, 6 (+ 7) |

After the run of all combinations, two sentences in the README were changed. Format, Clippy, the tests with all features, the documentation tests and the package were run again on the final checksum. The other rows are from the state before (`3392cd96…829c59`).

| Check | Result |
| --- | --- |
| Format; Clippy with `pedantic`, warnings as errors, all 14 combinations | Passed |
| `cargo doc`, warnings as errors | Passed |
| Rust 1.94.1, with all features and with none | `cargo check` passed |
| Known vulnerabilities | None, **with the list of 7 December 2026**, 20 days old |
| `cargo package` | 175 files with the two licence files, which were added after the last test run and are not part of the code checksum; builds. Its own tests passed for SQLite; those for PostgreSQL and MySQL were not run from the package |
| Migrations from an empty and from older schemas, on each database | Passed, part of the tests |

## Security

A [red-team exercise](security/red-team/RED_TEAM_REPORT.md) attacked the crate. What happened to each finding is in the [remediation log](security/red-team/REMEDIATION_LOG.md).

- **Found at first:** 0 critical, 1 high, 4 medium, 15 low and 11 informational. While these were being fixed, one more medium one turned up (RT-501).
- **The high one (RT-301):** on MySQL, a client that hung up could leave a transaction open, on which revoked sessions went on working. Fixed. Later, 1,500 dropped HTTP requests on each database did not bring it back.
- **The fixes were attacked again**, and reviewed twice. That found gaps, some caused by the fixes, none above low by the rating used here. They are fixed as well, RT-601 in part.
- **The last two fixes (RT-720, RT-721)** were tested with the attacker's code by whoever wrote them, not by a fresh attacker.

**All attackers and reviewers were AI agents of the same origin as the code.** That is no substitute for a review from outside.

## Open findings and accepted risks

| ID | Severity | What is left |
| --- | --- | --- |
| RT-601 | Low | Someone who knows the password can pause the authenticator. The owner then needs a recovery code or a reset by mail to change the password |
| RT-108 | Low | A password may be the user name. Addresses may contain invisible or look-alike characters |
| RT-202 | Low | Without `require_confirmed_email`, `change_email` still changes an address at once |
| SEC-3 | Low | Imported hashes take another time to check, and registration tells taken names |
| No ID | Low | About 2,000 dropped requests a second, without an account, starve the database pool, before and after the fixes. Needs a limit in front of the application |
| Host duties | | RT-207, 210, 211, 302, 310 to 314, 414: documented, not prevented |

## Deployment profiles

**Neither is approved for production yet.** This is what the design supports once the gates are closed.

| | A: one instance | B: several instances |
| --- | --- | --- |
| Design | Supported | **Not supported as it is** |
| Sessions, lockout, code counts, one-time tokens, revocation | In the database, at once | The same, shared |
| Rate limits | In memory, lost at a restart | **For each instance.** The total is the limit times the instances, unless you supply a shared `RateLimiter` |
| Limit on hashing | For the process | For each instance: size the database and memory for all |
| Tested with several processes | - | **NOT TESTED** |

**Rolling upgrades are not supported:** stop every old instance first. There is no way back but a backup.

## What the host has to do

The whole list is the [checklist](security-model.md#checklist-for-host-applications). Without these, the results here do not hold:

1. Use TLS, set request timeouts and size limits, and limit requests in front of the application.
2. Put sign-in and every route with a session inside `authenticate_with`, and state the right origin and proxies.
3. Limit sign-in, registration, reset and confirmation. Pass `lockout_on_failure: true`.
4. On MySQL, set `after_release` as in [DB-18](database-design.md#db-18-on-mysql-a-cancelled-request-left-its-transaction-open-fixed-was-high) for transactions of your own.
5. Keep the keys for two-factor apart from the database, with a backup.
6. Call `IdentityOptions::validate` at the start and `delete_expired_tokens` regularly.
7. Check who may do what: manager methods have no authorization.

## Performance

Compared with the state before the security fixes, in alternating runs: **no clear difference** in throughput, latency, statements or memory. A session check takes one statement as before. Three of 91 lines looked slower in five short pairs, and not in eight longer ones. [Numbers](performance-benchmarks.md#before-and-after-the-security-fixes).

## Not tested

- CI on this code; the present list of vulnerabilities.
- **Real authenticator apps.** The codes agree with RFC 6238 and a separate calculation, which is not the same.
- The changed browser example in a real browser: only its server side was tested. A real proxy.
- Load over a network or for longer than minutes, and several instances. The waiting times for the pool and for hashing were not measured on their own.
- MariaDB, other versions of MySQL, Windows, and Linux for this code.
- Moving a large, real, old MySQL database.

## Open gates

| | Gate | Who |
| --- | --- | --- |
| 1 | Commit this state, push it, and see CI pass on that commit | Owner |
| 2 | **Closed.** `LICENSE-MIT` and `LICENSE-APACHE` (REL-1) exist and are in the package. The owner named the copyright holder, "meccar" | |
| 3 | Enrol and sign in with at least two authenticator apps | Owner, with a phone |
| 4 | `cargo audit` with the present list | CI, or here after permission to download |
| 5 | Review of sign-in, sessions and two-factor by someone from outside | Owner |

**After the open gates, "ready for controlled production" with profile A can be decided.** "Ready for general release" also needs shared rate limits or a clear restriction to one instance, longer load tests, and experience from profile A.

Worth reporting to SQLx, once the owner agrees: the two defects in `sqlx-mysql` 0.9.1 behind RT-301 and RT-501.
