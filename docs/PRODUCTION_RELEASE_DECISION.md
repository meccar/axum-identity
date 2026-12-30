# Production release decision (P-02)

**Decision: PRE-RELEASE CANDIDATE.**

30 December 2026, for `0.1.0-rc.1`. **One high finding is open: [RT-A10-1](#open-findings-and-accepted-risks). `0.1.0-rc.1` must not be published before it is dealt with.** No other critical, high or medium one is known, which does not mean that there is none. It is not "ready for controlled production", because [gates are open](#open-gates).

## What was verified

**This section is the only place with the present commit, checksum and test numbers.** Those in other documents describe earlier states.

| | |
| --- | --- |
| Commit | `163f3f1`, and changes that are not committed yet: a test (`tests/contract/cookies.rs`) allows for the time that passes on a slow machine, and CI and the makefile check more (A-09) |
| Code checksum | `491a1f1c8030c4b1b10f0d1fdae4662fa89856bdb477c7d2d32ada1d2ec7775b`, **with these changes**: sources, tests, examples, migrations, README, build and CI files |
| CI | All four jobs passed on `163f3f1` on 28 December 2026 ([run](https://github.com/meccar/axum-identity/actions/runs/52249543570)): Linux, Rust 1.94, and every test on the three databases. **Not run yet with these changes**, so the new CI checks have not run on GitHub |

**This is not the release commit.** Everything has to pass again on the one that is released (A-11 in the [release plan](RELEASE_PLAN.md)). To compare, run:

```bash
git ls-files -co --exclude-standard -- src tests examples migrations Cargo.toml Cargo.lock build.rs makefile README.md .cargo rust-toolchain.toml .github | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256
```

## Results

28 December 2026, macOS on Apple M1. PostgreSQL 17 and MySQL 8.4 were real servers in containers. `REQUIRE_DB_TESTS=1`, so a missing server fails the run. In the last run of each, nothing failed, was ignored, or was "NOT RUN".

| Features | Unit | SQLite | PostgreSQL | MySQL | Statement count | Documentation |
| --- | --- | --- | --- | --- | --- | --- |
| **All** | 85 | 339 | 323 | 330 | 1 | 25 + 7 that must not compile |
| Default | 75 | 288 | | | 1 | 10 + 7 |
| None (before the last migration, which it does not contain) | 52 | | | | | 6 + 7 |
| Each database alone, and with `web`, `bcrypt` or `mfa` (12 sets) | | | | | | Passed in CI on `163f3f1` |

The run before had two failures, on PostgreSQL and MySQL, both in the test that was then changed. The machine was overloaded, and the library did not change: [log](security/red-team/REMEDIATION_LOG.md#afterwards). The unit tests with all features ran before that change, which does not touch them.

| Check | Result |
| --- | --- |
| Format; Clippy with `pedantic`, warnings as errors | Passed with all features. All 15 feature sets passed on the code of `ec4d240`; since then only a migration for MySQL and tests changed |
| `cargo doc`, warnings as errors | Passed. docs.rs uses a nightly compiler: **NOT TESTED** |
| Rust 1.94 | `cargo check` passed, here and in CI. The tests did not run with it |
| Known vulnerabilities | None, with the list that CI downloaded on 28 December 2026 |
| `cargo package` | 178 files, and it builds. On 30 December 2026 its tests passed on macOS with all features: 85 unit, 339 SQLite, 323 PostgreSQL, 330 MySQL, 1 statement count, 25 + 7 documentation. **On Linux: NOT TESTED** |
| Migrations from an empty and from older schemas, on each database | Passed, part of the tests |

## Security

A [red-team exercise](security/red-team/RED_TEAM_REPORT.md) attacked the crate. What happened to each finding is in the [remediation log](security/red-team/REMEDIATION_LOG.md).

- **Found at first:** 0 critical, 1 high, 4 medium, 15 low and 11 informational. While these were being fixed, one more medium one turned up (RT-501).
- **The high one (RT-301):** on MySQL, a client that hung up could leave a transaction open, on which revoked sessions went on working. Fixed. Later, 1,500 dropped HTTP requests on each database did not bring it back.
- **The fixes were attacked again**, and reviewed twice. That found gaps, some caused by the fixes, none above low by the rating used here. They are fixed as well, RT-601 in part.
- **The last two fixes (RT-720, RT-721)** were tested with the attacker's code by whoever wrote them, not by a fresh attacker.
- **Found afterwards, by CI:** on MySQL, different users who signed in at about the same time could deadlock when a session got a new token. Fixed on 28 December 2026. It gave nobody access.

**All attackers and reviewers were AI agents of the same origin as the code.** That is no substitute for a review from outside.

## Open findings and accepted risks

| ID | Severity | What is left |
| --- | --- | --- |
| **RT-A10-1** | **High, open, not accepted** | Someone with a stolen session in which the owner entered the password at most 5 minutes ago can turn two-factor on for an account without it, with their own device and **without knowing the password**. That ends the owner's sessions. The owner can no longer sign in or change the password, and a password reset does not help: only an administrator can turn two-factor off. Reproduced on all three databases and through the browser example: [report](security/red-team/A10_REPORT.md) |
| RT-A10-2 | Low to medium, by reading only, **not reproduced** | In the browser example, a thief with any stolen session can keep ending the owner's new sessions, because listing and ending sessions has no limit |
| RT-601 | Low | Someone who knows the password can pause the authenticator. The owner then needs a recovery code or a reset by mail to change the password |
| RT-202 | Low | Without `require_confirmed_email`, `change_email` still changes an address at once |
| SEC-3, timing | Low | **A wrong password for an existing user takes longer than an unknown name:** about 0.6 ms on SQLite, 0.8 ms on PostgreSQL and 2.8 ms on MySQL. See [below](#the-timing-difference-in-sign-in). **Accepted by the owner on 28 December 2026 for `0.1.0-rc.1` only.** To be decided again before 0.1.0 |
| SEC-3, other | Low | Hashes with other settings, such as imported ones, take another time to check, and registration tells taken names |
| RT-721, remainder | Low | A request that uses a session at the moment when it is ended can fail with a deadlock on PostgreSQL and MySQL. Nothing is half done, and it can be repeated |
| RT-108 | Informational | Addresses may contain invisible or look-alike characters. A name changed later to what the password already is, is not noticed |
| No ID | Low | About 2,000 dropped requests a second, without an account, starve the database pool, before and after the fixes. Needs a limit in front of the application |
| Host duties | | RT-207, 210, 211, 302, 310 to 314, 414: documented, not prevented |

### The timing difference in sign-in

A counted failure commits a changed row, which the other refusals do not. Measured on 28 December 2026 with a release build, default Argon2 settings and the databases on the same machine: 400 attempts of each kind in rotating order, each account below the lockout.

| | Unknown user | Wrong password | Locked | One attempt is slower than one for an unknown user | The same for the median of 5 |
| --- | --- | --- | --- | --- | --- |
| SQLite | 15.4 ms | 16.0 ms | 15.4 ms | 75% | 79% |
| PostgreSQL | 22.6 ms | 23.4 ms | 22.6 ms | 63% | 72% |
| MySQL | 23.2 ms | 26.0 ms | 23.4 ms | 79% | 89% |

50% would mean that nothing can be told apart. **So someone close to the server can find out who has an account, with uncertainty.** A network hides much of it, but not reliably. The fifth attempt locks the account, and limits by address and account make it slow. Neither prevents it.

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

- **The packaged crate on Linux.** CI now has a job for it, which also covers PostgreSQL and runs only when CI is started by hand. It has not run yet. The default features and `cargo doc` are in CI too, from the same change.
- **Newer dependencies than those in `Cargo.lock`**, which users get. A weekly CI job is written and has not run yet.
- **Real authenticator apps.** The codes agree with RFC 6238 and a separate calculation, which is not the same.
- The changed browser example in a real browser: only its server side was tested. A real proxy.
- Load over a network or for longer than minutes, and several instances. The waiting times for the pool and for hashing were not measured on their own.
- MariaDB, other versions of MySQL and PostgreSQL, and Windows.
- Moving a large, real, old MySQL database.

## Open gates

### Before `0.1.0-rc.1` is published

It is published as **not for production**, so these are fewer.

| | Gate | Who |
| --- | --- | --- |
| 1 | A verified release commit: all checks here and in CI on the same state. CI passed on `163f3f1`, which is not that commit | Agent, then owner |
| 2 | A private way to report a vulnerability. `SECURITY.md` exists, but **GitHub's private reporting was still off on 29 December 2026** | Owner |
| 3 | The package tested on Linux with all three databases. The CI job is written: it has to pass on GitHub | Owner pushes, and starts CI by hand |
| 4 | RT-720 and RT-721 attacked by someone who did not fix them. **Done in part on 30 December 2026:** the promise behind RT-720 was broken in another way (RT-A10-1). For RT-721, `revoke_sessions` held in 1,100 races against a password confirmation. Races against an email confirmation, a password change, two-factor and a sign-in were **not** attacked independently | Agent: fix RT-A10-1, then attack again in a new session |

### Before "ready for controlled production"

| | Gate | Who |
| --- | --- | --- |
| 5 | Enrol and sign in with at least two authenticator apps | Owner, with a phone |
| 6 | Try the browser example in a real browser and behind a real proxy | Owner |
| 7 | **Review of sign-in, sessions and two-factor by someone from outside.** A review by an AI agent does not close this | Nobody in sight |
| 8 | Decide again about the timing difference | Owner |

**Closed:** both licence files exist and name the copyright holder, "meccar" (REL-1). `cargo audit` passed in CI on 28 December 2026.

**After all gates, "ready for controlled production" with profile A can be decided.** "Ready for general release" also needs shared rate limits or a clear restriction to one instance, longer load tests, and experience from profile A.

## Defects in SQLx

Others have reported the two defects in `sqlx-mysql` 0.9.1 behind RT-301 and RT-501, so there is nothing left to report. On 29 December 2026 0.9.1 was the newest version, and no fix was merged. **The crate's own protection stays necessary.**

| | Issue | Proposed fix |
| --- | --- | --- |
| RT-301, a cancelled `BEGIN` | [#4467](https://github.com/transact-rs/sqlx/issues/4467), open | [#4468](https://github.com/transact-rs/sqlx/pull/4468), open |
| RT-501, a cancelled prepare | [#4427](https://github.com/transact-rs/sqlx/issues/4427), open | [#4428](https://github.com/transact-rs/sqlx/pull/4428), open |
