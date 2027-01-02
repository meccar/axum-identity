# Production release decision (P-02)

**Decision: PRE-RELEASE CANDIDATE.**

31 December 2026. **`0.1.0-rc.1` is published** on [crates.io](https://crates.io/crates/axum-identity/0.1.0-rc.1), as not for production. The high finding [RT-A10-1](#rt-a10-1-three-ways-in) and the medium one [RT-A10-2](#the-fix-of-rt-a10-2) are fixed, independent attacks on both fixes held, and **the owner closed both on 31 December 2026**. No other critical, high or medium one is known, which does not mean that there is none. It is not "ready for controlled production", because [gates are open](#open-gates).

## What was verified

**This section is the only place with the present commit, checksum and test numbers.** Those in other documents describe earlier states.

| | |
| --- | --- |
| Commit | `ed36f2f`, tag `v0.1.0-rc.1`. `master` has the same files. Its code is that of `86eee78`, with the fix of RT-A10-2. After that, only documents and the date in `CHANGELOG.md` changed: the code checksum is the same |
| Package | SHA-256 `64936294fe1557ee78e8deb6cf6b59309596bd7e6997b35658a7a57a6b7f403a`. The one on crates.io is the same, and names `ed36f2f` as its commit |
| Code checksum | `b8ac3df1350bd3caee4bc752455d937a664a0dc82af50302c94dde17f42b44f9`: sources, tests, examples, migrations, README, build and CI files |
| CI | The [run for pull request 10](https://github.com/meccar/axum-identity/actions/runs/52883817050) passed on `ed36f2f` on 31 December 2026: Linux, Rust 1.94, the documentation, and on the three databases the tests with all features, the defaults, none, and each database alone. **The run started by hand, which has everything, was NOT RUN on `ed36f2f`: skipped by decision of the owner.** It [passed](https://github.com/meccar/axum-identity/actions/runs/52879927501) on `39b6ab9`, which differs only in documents and the date in `CHANGELOG.md`: every feature set, the package, and newer dependencies. Its logs were not read, because GitHub shows them only after signing in. But these jobs set `REQUIRE_DB_TESTS=1`, with which a test fails if its database is missing |

**This is the release commit.** The next version needs all of it again. To compare, run:

```bash
git ls-files -co --exclude-standard -- src tests examples migrations Cargo.toml Cargo.lock build.rs makefile README.md .cargo rust-toolchain.toml .github | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256
```

## Results

31 December 2026, macOS on Apple M1. PostgreSQL 17 and MySQL 8.4 were real servers in containers. `REQUIRE_DB_TESTS=1`, so a missing server fails the run. In the last run of each, nothing failed, was ignored, or was "NOT RUN".

| Features | Unit | SQLite | PostgreSQL | MySQL | Statement count | Documentation |
| --- | --- | --- | --- | --- | --- | --- |
| **All** | 85 | 350 | 330 | 337 | 1 | 25 + 7 that must not compile |
| Default | 75 | 292 | | | 1 | 10 + 7 |
| None | 52 | | | | | 6 + 7 |
| Each database alone, and with `web`, `bcrypt` or `mfa` (12 sets) | 52 to 69 | 268 to 314 | 261 to 307 | 268 to 314 | 1 on SQLite | 6 to 10 + 7 |

**5,885 tests in 15 feature sets,** on `ed36f2f`, on 31 December 2026: 0 failed, 0 ignored, none `NOT RUN`. In two parts: 1,912 on SQLite, 3,973 with all features and on PostgreSQL and MySQL. A first run stopped halfway because Docker had frozen, and was repeated in full.

| Check | Result |
| --- | --- |
| Format; Clippy with `pedantic`, warnings as errors | Passed with all feature sets |
| `cargo doc`, warnings as errors | Passed. docs.rs, which uses a nightly compiler, built it too: RUN on 31 December 2026 after publishing |
| Rust 1.94 | `cargo check` passed here and in CI. The tests did not run with it |
| Known vulnerabilities | None in 222 dependencies, with the list of 31 December 2026 |
| `cargo package` | 179 files, packed three times with the same checksum. **On Linux** its tests passed in CI on `39b6ab9`, with all features and all three databases. The package of `ed36f2f` itself was not tested on its own |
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
| RT-T09-1 | **Medium**, reproduced | Only in a host that offers sign-in with external logins: taking an account back, such as with a new password, does not remove linked logins, and nothing says so. Found on 2 January 2027, also in `0.1.0-rc.1` |
| RT-T09-2 | **Medium**, reproduced | Only in a host that links external logins by email address: the documentation of `confirm_email_without_proof` does not warn about what an earlier, unproven owner of the account left behind. Also in `0.1.0-rc.1` |
| RT-T09-3 | Low, reproduced | Removing an external login ends no session |
| RT-T09-4 | Low, reproduced | After an external login with two-factor, the session says that a password was used |
| RT-T09-5 | Low, reproduced | `UserLogin` can be read from a request. The checklist does not warn about it |
| RT-T09-6 | Low, reproduced | On PostgreSQL, a null character gives a server error in eight methods, and no access |
| RT-I14-1 | Low, reproduced | The advice for hosts that hide which email addresses are registered was incomplete |
| RT-T09-10 | **Medium**, reproduced | Only in a host with external logins: if the owner of an address confirms by mail an account that someone else registered with it, an ordinary new password does not get the other one out |
| RT-T09-11 to RT-T09-17 | Low, reproduced | Gaps in the new instructions for external logins, and two store methods that still give a server error for a null character on PostgreSQL |
| RT-T09-18, RT-T09-19 | Informational | Traps in the new functions of the README |
| RT-T09-7 to RT-T09-9 | Informational | Three places where the documentation is incomplete or wrong |
| RT-A10-3 | Low, reproduced | On MySQL with `READ COMMITTED`, which is not the default and which the documents advise against, `revoke_sessions` can miss a session that gets a new token at that moment. The next call ends it. A new token needs the password, or a code or mail that the owner asked for with it. A thief alone cannot cause it, but can make it likelier while the owner confirms the password |
| RT-A10-4 | Low, documented | A host that uses `find_recently_authenticated_user` before `add_password` lets a thief set a first password. The documentation of both, the README and the checklist warn about it now |
| RT-A10-5 | Low, documented | One unused code from the authenticator, with a recent stolen session, is enough for new recovery codes, which outlive a reset of the password. They do not replace the password. After a theft, the owner has to make new ones |
| RT-A10-6 | Low, new | With a session stolen in the last 5 minutes, five wrong codes pause the authenticator for 15 minutes, without the password. It cannot be disabled this way. Meanwhile the owner needs a recovery code |
| RT-601 | Low | Someone who knows the password can pause the authenticator. The owner then needs a recovery code or a reset by mail to change the password |
| RT-202 | Low | Without `require_confirmed_email`, `change_email` still changes an address at once |
| SEC-3, timing | Low | **A wrong password for an existing user takes longer than an unknown name:** about 0.6 ms on SQLite, 0.8 ms on PostgreSQL and 2.8 ms on MySQL. See [below](#the-timing-difference-in-sign-in). **Accepted by the owner on 28 December 2026 for `0.1.0-rc.1` only.** To be decided again before 0.1.0 |
| SEC-3, other | Low | Hashes with other settings, such as imported ones, take another time to check, and registration tells taken names |
| RT-721, remainder | Low | A request that uses a session at the moment when it is ended can fail with a deadlock on PostgreSQL and MySQL. Nothing is half done, and it can be repeated |
| RT-108 | Informational | Addresses may contain invisible or look-alike characters. A name changed later to what the password already is, is not noticed |
| No ID | Low | About 2,000 dropped requests a second, without an account, starve the database pool, before and after the fixes. Needs a limit in front of the application |
| Host duties | | RT-207, 210, 211, 302, 310 to 314, 414: documented, not prevented |

**RT-A10-3 to RT-A10-6: accepted by the owner on 31 December 2026, for `0.1.0-rc.1` only.** To be decided again before 0.1.0.

| ID | Why it can wait |
| --- | --- |
| RT-A10-3 | Only with an isolation level that is not the default and that the documents advise against. A second call ends the session |
| RT-A10-4 | Only in a host that sets a first password after no more than a recent sign-in. The documentation warns about it |
| RT-A10-5 | Needs a session from the last minutes and an unused code. New recovery codes end it, as the documentation says |
| RT-A10-6 | A pause of 15 minutes and no access. A recovery code still works |

**Closed by the owner on 31 December 2026,** each after independent attacks on the fix:

- **RT-A10-1 (high):** a stolen session with a recent sign-in was enough to take the account over without the password. [Three ways in](#rt-a10-1-three-ways-in), and [two attacks](#the-second-attack) on the fix.
- **RT-A10-2 (medium):** in the browser example, a stolen session could keep ending the owner's new ones, and so prevent a new password. [The fix](#the-fix-of-rt-a10-2). The library does not ask for the password there, so a host that offers a list of sessions has to.

### RT-A10-1: three ways in

What was possible before the fix:

| Way | What the thief gets | State |
| --- | --- | --- |
| `begin_enrollment`, `confirm_enrollment` | Two-factor with a device of their own, on an account without it. The owner cannot sign in or change the password, and a reset does not help: only an administrator can turn it off. [Report](security/red-team/A10_REPORT.md) | **Reproduced** on all three databases and through the browser example |
| `change_email`, with `require_confirmed_email` off | An address of their own on the account, at once. Then a password reset by mail | **Reproduced** on 30 December 2026 on all three databases. A lead by reading until then |
| `generate_email_change_token`, `confirm_email_change`, with it on | The same, because the thief can open the mail to their own address | **Reproduced**, as above |

In both email attacks the thief signed in with a new password, and the owner's no longer worked. The same calls in a session without a recent sign-in were refused. A host is exposed to these two if it offers a change of the address and a reset by mail. They were run against the library, not through a web application.

**Fixed in `cb627ea`.** All three calls take the current password as well. Five wrong ones end the session. The five new tests pass on every database, and all fail if the check is taken out. The attack through the browser example is refused too. **Known effects:** the three methods take a new argument, and an account without a password can no longer use them.

### The attack on the fix

A session that did not write the fix attacked `cb627ea` on 30 December 2026: [report](security/red-team/A10_FIX_REPORT.md). Its attacks were read and repeated here, with the results in the [remediation log](security/red-team/REMEDIATION_LOG.md).

- **Takeover without the password: held** on all three databases, in nine kinds of attack.
- **`revoke_sessions` against an email confirmation, a password change, two-factor and a sign-in: held** with the default isolation levels. A new sign-in during the call can start a session, as documented. RT-A10-3 is the exception, and **the repetition found it in more requests than the report**.
- **RT-A10-2: reproduced.** The report says that the thief cannot prevent a new password. **Its test does not show that:** there, the thief does nothing while the owner changes it.

**What was missing then:** the attacks on the account ran against the library, not over HTTP, and nobody had gone through every other operation that trusts a recent sign-in.

### The second attack

Another session attacked the same code on 30 December 2026: [report](security/red-team/A10_SECOND_REPORT.md). All of its attacks were repeated here, with numbers and corrections in the [remediation log](security/red-team/REMEDIATION_LOG.md).

- **RT-A10-1: held** on all three databases and over HTTP, also in every other operation that trusts a recent sign-in. **The owner closed it on 31 December 2026.**
- **`revoke_sessions` and a new password in races: held** with the default isolation levels.
- **RT-A10-2: worse than known.** Through the browser example, the owner changed the password in 0 of 40 tries while a thief kept ending sessions, and in 1 of 40 after first ending the thief's.

### The fix of RT-A10-2

In the browser example, ending another session takes the current password, and with two-factor on also a code. Five wrong passwords end the session that they come from. No library code changed. **The owner closed RT-A10-2 on 31 December 2026.** Commit `86eee78`. CI passed.

- **The test with a thief who ends sessions without a pause** failed before the fix, and passes now.
- **A fresh agent attacked only the changes:** [report](security/red-team/A10_THIRD_REPORT.md) and [addendum](security/red-team/A10_THIRD_REPORT_ADDENDUM.md). **It held.** The repetition, with a stronger attack with parallel guesses, is in the [remediation log](security/red-team/REMEDIATION_LOG.md).
- **What still keeps an owner out for a while:** a stranger can lock the sign-in for some minutes with wrong passwords, as documented, and RT-A10-6.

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

- **Real authenticator apps.** The codes agree with RFC 6238 and a separate calculation, which is not the same.
- The browser example in a real browser, except signing in and ending sessions without two-factor, which was tried in one. A real proxy.
- Load over a network or for longer than minutes, and several instances. The waiting times for the pool and for hashing were not measured on their own.
- MariaDB, other versions of MySQL and PostgreSQL, and Windows.
- Moving a large, real, old MySQL database.

## Open gates

### Before `0.1.0-rc.1` is published

It is published as **not for production**, so these are fewer.

| | Gate | Who |
| --- | --- | --- |
| 1 | A verified release commit: all checks here and in CI on the same state. All checks here passed on `ed36f2f`. **In CI, only what a pull request runs: the owner skipped the rest** on 31 December 2026, because it had passed on the same code | Done, with that exception |
| 2 | A private way to report a vulnerability. `SECURITY.md` exists, and GitHub's private reporting is on since 30 December 2026 (checked through its API). **Closed** on 31 December 2026: the owner confirms that GitHub's notifications arrive | Done |
| 3 | The package tested on Linux with all three databases. **Passed** on 31 December 2026, on `39b6ab9` ([run](https://github.com/meccar/axum-identity/actions/runs/52879927501)) | Done |
| 4 | RT-720, RT-721 and the fix of RT-A10-1 attacked by someone who did not write them. **Done**, in [two attacks](#the-second-attack). RT-721 and the fix held. The promise behind RT-720 did not (RT-A10-2). That is fixed, and [a third attack](#the-fix-of-rt-a10-2) on the fix held. **Closed** by the owner on 31 December 2026, together with both findings | Done |

### Before "ready for controlled production"

| | Gate | Who |
| --- | --- | --- |
| 5 | Enrol and sign in with at least two authenticator apps | Owner, with a phone |
| 6 | Try the browser example in a real browser and behind a real proxy | Owner |
| 7 | **Review of sign-in, sessions and two-factor by someone from outside.** A review by an AI agent does not close this | Nobody in sight |
| 8 | Decide again about the timing difference | Owner |

**Closed:** both licence files exist and name the copyright holder, "meccar" (REL-1). `cargo audit` passed in CI on 30 December 2026.

**After all gates, "ready for controlled production" with profile A can be decided.** "Ready for general release" also needs shared rate limits or a clear restriction to one instance, longer load tests, and experience from profile A.

## Defects in SQLx

Others have reported the two defects in `sqlx-mysql` 0.9.1 behind RT-301 and RT-501, so there is nothing left to report. On 29 December 2026 0.9.1 was the newest version, and no fix was merged. **The crate's own protection stays necessary.**

| | Issue | Proposed fix |
| --- | --- | --- |
| RT-301, a cancelled `BEGIN` | [#4467](https://github.com/transact-rs/sqlx/issues/4467), open | [#4468](https://github.com/transact-rs/sqlx/pull/4468), open |
| RT-501, a cancelled prepare | [#4427](https://github.com/transact-rs/sqlx/issues/4427), open | [#4428](https://github.com/transact-rs/sqlx/pull/4428), open |
