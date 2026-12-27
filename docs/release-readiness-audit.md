# Release readiness audit (R-10)

> **Superseded by the [release decision](PRODUCTION_RELEASE_DECISION.md).** The results and checksums here belong to the code **before** the red-team exercise (P-02) and its fixes. Some rows of the security review name what was added since.

**Decision: PRE-RELEASE CANDIDATE — no known critical or high issue, but release gates remain incomplete.**

Audited on 26 and 27 December 2026. This page keeps four things apart: what was **verified** by running it, what is **assumed**, what is **untested**, and what is **recommended**.

## What was audited

| State | Identity |
| --- | --- |
| Release audit (R-10) | Commit `7c697ffe64c5a946fae1acbe0a0307848b55c14e`. Its code is the state that passed the complete run: the checksum over all sources, tests, migrations, examples and build files is the same (`72924fd6…1a1849eb3`) |
| With the performance work (P-01) and the fixes of IMP-1 and IMP-5 | The same commit **plus changes that are not committed**. Checksum `be3eaf04…2701f4f5`, the same before and after the run |

**The second state has no commit SHA until it is committed.** The results below belong to it, and count for a release only if exactly it is committed.

## Why not better, why not worse

- **Not "ready for controlled production":** mandatory gates are open: GitHub Actions has not run on this code, no real authenticator app was tried, no reviewer from outside has looked at it, and the licence files are missing.
- **Not "not ready":** no critical or high finding is known. An independent review of the whole code found seven low ones, all fixed. **This means none was found, not that there is none.**

## Results on the final code (verified)

macOS on Apple M1, Rust stable and 1.94.1. PostgreSQL 17 and MySQL 8.4 were real servers in containers, with `REQUIRE_DB_TESTS=1`: a missing database fails the run.

| Check | Result |
| --- | --- |
| `cargo fmt --all --check`, `cargo check` and Clippy with warnings as errors, for all features and each database alone (`make format-check lint check`) | Passed |
| Clippy with `pedantic` | Passed |
| `cargo doc --all-features`, warnings as errors | Passed |
| `make check` with Rust 1.94.1 | Passed |
| `cargo audit --no-fetch`, for the library and for `performance/` | Passed; 1,626 advisories as of 7 December 2026, nothing ignored |
| `make test-databases` | **Passed, 0 failed, 0 ignored, 0 "NOT RUN"** |
| `examples/basic.rs` on SQLite | Runs |

| Features | Unit | SQLite | PostgreSQL | MySQL | Statement count | Documentation |
| --- | --- | --- | --- | --- | --- | --- |
| All | 72 | 276 | 265 | 266 | 1 | 22 + 7 that must not compile |
| None | 41 | | | | | 4 + 7 |
| `sqlite` | 47 | 224 | | | 1 | 4 + 7 |
| `postgres` | 41 | | 217 | | | 4 + 7 |
| `mysql` | 41 | | | 218 | | 4 + 7 |
| `sqlite,web` | 58 | 243 | | | 1 | 8 + 7 |
| `sqlite,bcrypt` | 52 | 226 | | | 1 | 4 + 7 |
| `sqlite,mfa` | 56 | 252 | | | 1 | 5 + 7 |

Nine deliberate faults were put into the new session check, on SQLite. Tests noticed seven at once. The other two removed one of the two checks for a lockout by an administrator, which the store and the manager both make. One more test now notices when the store does not check it, and when neither does. If only the manager leaves it out, nothing changes and no test notices.

The fixes of IMP-1 and IMP-5 were undone in four ways, one at a time. Tests failed each time.

That a missing database is not taken for a pass was checked: without `TEST_MYSQL_URL`, the run with `REQUIRE_DB_TESTS=1` fails (exit 101), and without that setting the tests print `NOT RUN` **and pass**. So a plain `make test` or `make verify` proves nothing for PostgreSQL and MySQL.

## Security review (verified unless noted)

| Area | Status | Evidence |
| --- | --- | --- |
| Password hashing and upgrade | Implemented and supported | Argon2id, weak settings refused; upgraded at sign-in without overwriting a newer hash (`races::upgrading_a_hash_does_not_undo_a_password_change`) |
| Overload of hashing | Implemented and supported | [Flood of sign-ins](performance-benchmarks.md#a-flood-of-sign-ins); `hardening::a_full_queue_refuses_known_and_unknown_users_alike` |
| Refusals do not tell why | Implemented with limitations | The same answer, one hash and the same statements (`tests/statements.rs`). What is left: [SEC-3](security-model.md) |
| Password reset, confirmation | Implemented and supported | Hashed, expire, work once (`tests/contract/{reset,confirmation}.rs`). Since then, an address can be changed after the new one is confirmed (`tests/contract/email_change.rs`) |
| Sessions | Implemented and supported | Only the hash is stored; end with stamp, lockout, expiry, idle limit (`tests/contract/{sessions,issued_sessions,session_details}.rs`) |
| TOTP | Implemented with limitations | A code works once: of four at the same time, one was accepted, in each of 60 rounds on every database. **Real authenticator apps: untested** |
| Recovery codes | Implemented and supported | Ten, hashed, each works once, also at the same time |
| Turning two-factor on and off, resetting it | Implemented and supported | Need a fresh proof, end other sessions (`tests/contract/two_factor.rs`) |
| Secrets at rest, rotation of keys | Implemented and supported | Encrypted for one owner and purpose. A missing or wrong key is an error, never a sign-in |
| Cookies, origin check, CSRF | Implemented and supported | `tests/contract/cookies.rs`, and in a browser. **Behind a real proxy: untested** |
| Rate limits | Implemented with limitations | In memory, for each instance on its own. Addresses from `Forwarded` headers only from listed proxies |
| Concurrent changes | Implemented and supported for users | `tests/contract/races.rs`. Roles have no such check |
| OAuth and OpenID Connect, limits shared by instances, passkeys | Planned, not implemented | [Feature matrix](feature-matrix.md) |

### Can a session start without the required factors?

**Not through the sign-in API, as far as was found.** All places that issue a session were read:

| Path | What it requires |
| --- | --- |
| `authenticate`, then `create_session` | The password. `authenticate` returns the user as `needs_second_factor`, not as `user`, if a second factor is due, and `create_session` refuses a user who has two-factor on |
| `TwoFactorManager::complete_sign_in` | A challenge that only a right password starts, and a code. Every change of the user in between ends it |
| `confirm_password`, `change_password`, `change_email`, `confirm_email_change` | A live session, and the password, a fresh proof or a token from the new address. With two-factor on, a new password takes a fresh proof as well. They replace that session and keep how it was started |
| `confirm_identity`, `confirm_enrollment`, `disable` | A live session and, as each requires, a fresh proof or a code |

**Public functions below that level can.** They trust their caller, by design, and a host can misuse them: `create_session` for a user without two-factor who has not signed in, `start_challenge`, the methods of the stores, `UserAccountManager::update`, `disable_two_factor_without_proof`, `set_password`, `Principal::new`. The list is in [Ways to start a session](security-model.md#ways-to-start-a-session).

## Operation in production (verified on all three databases unless noted)

| Subject | Result |
| --- | --- |
| Migration | Forward only, from an empty and from an older schema. On MySQL a migration that stops halfway can be repaired by hand: tested |
| Old MySQL databases | `migrate()` refuses one whose ID columns have the old collation. The way out in [upgrading](upgrading.md) was tested with a small database, **not with real data** |
| Rollback | **There is none.** Going back means restoring the backup |
| Backup and restore | Rows survive. **A restore also brings back revoked sessions, used recovery codes and old passwords**: run `DELETE FROM security_tokens` afterwards |
| Clean-up | `delete_expired_tokens` works in batches. The host has to call it |
| Keys | Rotation works. Removing the old key before all secrets are renewed locks those users out of TOTP; recovery codes still work |
| Logging | The crate logs nothing. **On MySQL the text of a database error contains values of the row**: log only `code()` and `kind()` |
| Failures | With PostgreSQL stopped: errors, never a success, and recovery without a restart |
| Several instances | Share sessions, lockout and code counts. **Rate limits and the hashing limit are per instance** |
| Exhaustion | 600 sign-ins at once: 264 answered, 336 refused at once, memory bounded. Expired tokens per user are not limited |

## Findings

No critical, no high and, apart from the contents of the package, no medium one is open.

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| SEC-3 | Low, what is left | Hashes with other settings take another time to check; registration reveals taken names | [security-model.md](security-model.md) |
| REL-1 | **Blocks a release** | `LICENSE-MIT` and `LICENSE-APACHE` are missing, though README and `Cargo.toml` name them | `cargo package --list` |
| REL-2 | Medium, release only | **Fixed since.** The package contains `identity.db`, `rust-analyzer.check.command/`, `.claude/`, `.vscode/`, `CLAUDE.md` and `PR_DESCRIPTION.md` | The same |
| REL-3 | Low | **Fixed since:** removed. Public options and types that do nothing, such as `auto_migrate` | [Feature matrix](feature-matrix.md) |
| REL-4 | Low | **Fixed since:** `make verify` says so. Without database URLs, PostgreSQL and MySQL tests pass without running | `tests/common/mod.rs:68` |
| REL-5 | Low | **Fixed since.** The Docker targets of the `makefile` refer to a file that does not exist | `makefile` |

**Fixed in this audit**, each with a test that fails without the fix:

| ID | Severity | What it was |
| --- | --- | --- |
| L1 | Low | Turning two-factor on or off counted as a fresh proof of identity |
| L2 | Low | Signing out everywhere left a started second step alive |
| L3 | Low | Documentation did not say that database errors on MySQL contain row values |
| L4 | Low | A null character in an ID was a database error on PostgreSQL |
| L5 | Low | Names of any length were normalized |
| L6, L7 | Low | The example looked a user up by address on reset, and pointed to the wrong function |
| DB-7, DB-16, DB-17, IMP-3 | Medium and low | ID types, lengths of texts, collation of IDs on MySQL, a refused change that altered the caller's user |
| IMP-1 | Medium | Updating a role that no longer exists returned `Ok`. It is `sqlx::Error::RowNotFound` now |
| IMP-5 | Medium | A stored hash in an unknown format looked like a wrong password. It is an error now, which a sign-in hides from the caller: the same answer, one hash and the same statements |
| P-1, P-2 | High and medium, performance only | [Performance audit](performance-audit.md) |

`examples/basic.rs` also failed when run, because nothing ran it. The test targets of the `makefile` now do.

## Release gates

| Gate | State |
| --- | --- |
| Lint, tests on three databases, oldest Rust version, documentation, known vulnerabilities | **Passed** here |
| No critical or high finding | **Passed**, as far as known |
| GitHub Actions on the final commit | **Open.** The last green run is `7c697ff`, without the changes since |
| The final state is one commit | **Open**: P-01 and the fixes of IMP-1 and IMP-5 are not committed |
| Licence files | **Open** (REL-1) |
| Contents of the package | **Open** (REL-2) |
| TOTP with real authenticator apps | **Open** |
| Review by someone from outside | **Open** |

## Risks and decisions that block a release

1. **Which licence files to add.** The holder of the copyright has to be named.
2. **Options without an effect:** remove them before 0.1, while nobody depends on them, or build them.
3. **PD-1:** OpenID Connect needs the crate `rsa`, which has an open advisory. Only for the milestone that adds it.

## Assumptions

- The database, its backups and the keys are not readable by strangers. The clock is right within a TOTP step.
- The host uses TLS, lists its proxies, sets a timeout, limits sign-ins, and calls the clean-up.
- Argon2, ChaCha20-Poly1305, SQLx and Axum are correct. The list of vulnerabilities is the local copy of 7 December 2026: refresh it before a release.

## Untested

- Real authenticator apps. The codes agree with RFC 6238 and with a separate calculation, which is **not** the same.
- A real proxy, a real network, a database on another machine, days of load.
- MariaDB, MySQL other than 8.4, Windows, and Linux for the final code.
- Moving a real old MySQL database.
- Users with hundreds of roles, claims or sessions.

## What to do, in this order

| | Step | Why |
| --- | --- | --- |
| 1 | Commit this state, push, and let GitHub Actions run | Without it no commit is verified |
| 2 | Add the licence files; exclude tool files from the package and remove `identity.db` | Blocks publishing |
| 3 | Enrol and sign in with at least two authenticator apps | The largest claim without evidence |
| 4 | Remove or build the options without an effect | Breaking later, free now |
| 5 | Have someone from outside review sign-in, sessions and two-factor | Every review so far came from the same source |
| 6 | Make `make verify` fail or say clearly when databases were left out | REL-4 |
| 7 | Changing an address only after confirmation; then rate limits shared by instances; then external sign-in | [Roadmap](production-readiness-roadmap.md) |

**Until steps 1 to 3 are done, do not use it in production.** After them, "ready for controlled production" can be decided again.
