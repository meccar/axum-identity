# Release plan: 0.1.0-rc.1, then 0.1.0

Written on 28 December 2026. Nothing is published. **What has been done since is marked at each task.** Section 1 describes the state before. It has two goals:

- **A:** publish `0.1.0-rc.1` to crates.io.
- **B:** release `0.1.0` as "ready for controlled production, single instance".

| State looked at | |
| --- | --- |
| Local `develop` | `07691b2`, the same as on GitHub. Three documents have changes that are not committed: `PR_DESCRIPTION.md`, `docs/PRODUCTION_RELEASE_DECISION.md`, `docs/security/red-team/REMEDIATION_LOG.md` |
| GitHub `master` | `1fb5e2a`. The merge of PR #7, and then a commit that **deletes the whole `docs/` folder**. `PR_DESCRIPTION.md` is gone there too |
| Code checksum | `ab49c09c…84cd` on both. They differ only in documents |

**Main result:** the code and the package hold up. What blocks rc.1 is around them: links in the README that lead nowhere, wrong statements, no private way to report a vulnerability, and one API decision that is cheap now and breaking later.

## Your decisions of 28 December 2026

| Topic | Your answer | What it means here |
| --- | --- | --- |
| Documents | `docs/` stays on `develop` only. **Changed on 30 December 2026: on `develop` and `master`** | A-01 is about links and merges now. The release tag goes on a commit of `develop`, so that the README's links to it find the documents |
| API | It may grow or be fixed, not change. `sqlite` stays a default feature | No renaming, no removal. A-02 and A-03 contain only additions. `#[non_exhaustive]`: **yes** |
| crates.io | You create the account, with GitHub `meccar` | A-12. There is no second owner, so nobody could step in for you |
| Security reports | The agent `security-remediation-engineer` | It checks and fixes. **It cannot receive reports or answer by itself**, so GitHub sends them to you, and you start it: A-07 |
| Timing difference | Accepted for rc.1, openly listed | A-08. Decide again before 0.1.0 |
| Outside review | A Claude agent, no budget | Planned as B-10. **It does not close the gate**, by your own rule for this plan: see [what 0.1.0 may be called](#what-010-may-be-called) |
| Databases | SQLite, PostgreSQL and MySQL | All three are supported equally, and every check runs on all of them. MariaDB is not included |

## 1. Claim check

VERIFIED means: checked on 28 December 2026 against code, git, a public API or a command. Where a test is the evidence, it shows what the test covers and no more.

### Claims you asked about

| Claim | Status | Evidence |
| --- | --- | --- |
| PR text: `verify_password`, `hash_password` and `check_password` of `TIdentityManager` are removed | **VERIFIED** | No such method in `src/core/abstractions/identity_manager.rs`, and no `#[deprecated]` anywhere in `src`. They were removed in `7c697ff`. The methods of the same name on the trait `PasswordHasher` are meant to stay |
| README: they are deprecated | **CONTRADICTED** | `README.md:593`, `:598` and `:600` list them as "Deprecated". Calling them does not compile |
| PR text: a counted sign-in failure takes 0.6 to 3 ms longer | **VERIFIED**, still true | Measured again, see [below](#the-timing-difference-in-sign-in) |
| `docs/security-model.md`: after five attempts the account looks like an unknown one | **VERIFIED** | Locked and unknown users took the same time on SQLite and PostgreSQL, and nearly so on MySQL |
| Release decision: the table of open findings and accepted risks is complete | **CONTRADICTED** | The timing difference is missing. The SEC-3 row names only imported hashes and registration |
| CI of the present HEAD | **VERIFIED green** | `07691b2`: both runs passed. `e460912` (merge): passed. `1fb5e2a` (`master`): all four jobs passed |
| RT-720 and RT-721 are fixed | Tests **VERIFIED**, independent check **missing** | Their regression tests pass. The log itself says that whoever fixed them attacked them again |
| The defects behind RT-301 and RT-501 are still to be reported to SQLx | **CONTRADICTED** | Others have reported both: [#4467](https://github.com/transact-rs/sqlx/issues/4467) and [#4427](https://github.com/transact-rs/sqlx/issues/4427) |

### README

| Claim | Status | Evidence |
| --- | --- | --- |
| No release on crates.io | VERIFIED | The API answers that the crate does not exist, and the index answers 404 |
| Rust 1.94+ | VERIFIED | The CI job with 1.94.0 passes. It runs `cargo check`, not the tests |
| Links to `docs/…` | **CONTRADICTED** | 10 links go to `docs/`, and those files answer 404 on the default branch |
| Rust examples compile | VERIFIED | 24 documentation tests, and 7 that must not compile |
| One hash takes about 15 ms | VERIFIED | A whole refused sign-in took 15.4 ms on SQLite here |
| A request with a session costs one statement | VERIFIED | `tests/statements.rs` passes |

### Release decision

| Claim | Status | Evidence |
| --- | --- | --- |
| Commit `None yet` (on GitHub), `Not green yet` (local edit) | **CONTRADICTED**, stale | See the CI row above |
| Checksum `7dad1c15…` (on GitHub) | **CONTRADICTED**, stale | It is `ab49c09c…84cd` since the tests were changed. The local edit has the right one |
| Gate 1: CI is still to pass on the committed state | **Stale** | Passed. It has to pass again on the release commit |
| Tests with all features: 84 unit, 337 SQLite, 321 PostgreSQL, 327 MySQL | VERIFIED | Run again from the packaged crate, with the same numbers |
| 175 files in the package, and it builds | VERIFIED | `cargo publish --dry-run --locked` |
| The package's PostgreSQL and MySQL tests were not run | **Stale** | They ran and passed on macOS. **On Linux: NOT TESTED** |
| Linux is not tested for this code | **CONTRADICTED**, stale | CI runs on `ubuntu-latest` with all three databases. MariaDB, Windows and other MySQL versions remain untested |
| No known vulnerabilities | VERIFIED | The audit job passes on `1fb5e2a`, and `.cargo/audit.toml` ignores nothing |
| RT-108 is "Low" | **CONTRADICTED** | The remediation log and `security-model.md` say informational |
| "No clear difference" in speed after the security fixes | NOT CHECKABLE | Not measured again for this plan |

### Security documents and PR text

| Claim | Status | Evidence |
| --- | --- | --- |
| Remediation log: "Nothing here is committed", "CI has not run on it", REL-1 "Open", "173 files" | **CONTRADICTED**, stale | Committed in `38cef07`, CI is green, both licences exist, 175 files. The notes at the end of the log correct two of these |
| `RED_TEAM_REPORT.md` has not been changed | VERIFIED since `38cef07` | SHA-256 `c9608a84…1921150`. Earlier states are not in git |
| 1,500 dropped requests per database, 0 of 1,000 failed sign-outs, "each fix was taken out and its test failed" | NOT CHECKABLE | Measurements of the exercise. The code is not in the repository, and they were not repeated |
| Protection against dropped requests on MySQL works, and tests notice if it is missing | VERIFIED | With the guard switched off in a copy, 9 of 11 cancellation tests failed (27 December) |
| PR text: password rules (15 to 128 characters, 5 different), 256 waiting hashes, no `Serialize` for `UserAccount` and `UserToken` | VERIFIED | `src/core/config.rs`, the entities |
| PR text: CI has not run on the latest changes | **CONTRADICTED**, stale | See above |
| PR text: runs 51756122449 and 51763324137 passed | VERIFIED | GitHub API |
| PR text: 2.4 times as many requests; counts of removed protections | NOT CHECKABLE | Not repeated |
| `PR_DESCRIPTION.md` describes the pull request | **CONTRADICTED** | PR #7 is merged with another, short text. The long one exists only as a local change |
| `upgrading.md`: moving an old MySQL database | NOT CHECKABLE | It says itself that the oldest schema was not tried. No released version needs it |

### The timing difference in sign-in

Release build, default Argon2 settings, databases on the same machine. 400 attempts of each kind in rotating order, each account below the lockout.

| | Unknown user | Wrong password | Locked | A single wrong-password attempt is slower than one for an unknown user | The same for the median of 5 |
| --- | --- | --- | --- | --- | --- |
| SQLite | 15.4 ms | 16.0 ms | 15.4 ms | 75% | 79% |
| PostgreSQL | 22.6 ms | 23.4 ms | 22.6 ms | 63% | 72% |
| MySQL | 23.2 ms | 26.0 ms | 23.4 ms | 79% | 89% |

50% would mean that nothing can be told apart.

**Can it enumerate accounts? Yes, with uncertainty.** An attacker close to the server learns something from one attempt, and more from five. A network hides much of it, though requests sent at the same moment can cancel out part of that noise. What stands against it: the fifth attempt locks the account for five minutes, which also makes it visible, and rate limits, if the host sets them.

**Why is it missing from the release decision?** No document gives a reason. `security-model.md` and the PR text describe it. The decision seems to have shortened SEC-3 and lost it. You accepted it for rc.1 on 28 December 2026. Task A-08 puts it into the documents.

### SQLx: are the guards still needed?

**Yes.** The newest release is 0.9.1 (18 November 2026), the version in use.

| | Issue | Fix | On 28 December 2026 |
| --- | --- | --- | --- |
| RT-501, cancelled prepare | [#4427](https://github.com/transact-rs/sqlx/issues/4427), open, no comments | [#4428](https://github.com/transact-rs/sqlx/pull/4428) | Open, no review |
| RT-301, cancelled `BEGIN` | [#4467](https://github.com/transact-rs/sqlx/issues/4467), open | [#4468](https://github.com/transact-rs/sqlx/pull/4468) | Open, a collaborator has asked for changes |

`prepare_statement` and `transaction.rs` on SQLx's `main` are as in 0.9.1. Remove `TransactionConnection` only when a release has both fixes, the crate requires that release, and `tests/contract/cancellation.rs` and `tests/mysql.rs` pass without the guard. The guards do no harm with a fixed SQLx, so a user who gets 0.9.2 is safe. SQLx types are part of this crate's API, so a new breaking version of SQLx means one here.

### Open low findings: fix or accept

| ID | Recommendation | Reason |
| --- | --- | --- |
| RT-601: someone with the password can pause the authenticator | **Accept** | Lifting the pause would bring back guessing (RT-201). A recovery code and a reset by mail still work. Ask the reviewers of B-10 about it |
| RT-202, remainder: `change_email` changes an address at once | **Accept**, with a clear warning in its documentation | You do not want existing methods renamed. The option `require_confirmed_email` already makes it refuse, and `confirm_email_change` is the safe way |
| RT-108: a password may equal the user name | **Fix before rc.1** by an addition | `PasswordValidator::validate` does not get the user name. A second method that does, with a default that calls the first, breaks nobody |
| RT-108: invisible and fullwidth characters in addresses | **Accept** | Refusing them can lock out real addresses. The mail token proves the address |
| SEC-3: a counted failure takes longer | **Accepted by you for rc.1**, listed openly. Decide again before 0.1.0 | Equal work would need a write that all refusals share, which they would then queue for, or a fixed answer time |
| SEC-3: imported hashes take another time | **Accept** | Ends with the next sign-in. Weakening strong hashes would be worse |
| SEC-3: registration tells taken names | **Accept** | The user has to choose another name. Limit registration |
| About 2,000 dropped requests a second starve the pool | **Accept**, as a duty of the host | A limit in front of the application has to stop it. State it in the README |
| RT-721, remainder: a request that uses a session as it ends can fail with a deadlock | **Accept** | Nothing is half done, and it can be repeated |
| SEC-8: common passwords are allowed unless the host checks | **Accept** | A list is the host's choice. Already on the checklist |
| SEC-7: no short phone codes | **After 0.1.0** | A new feature |

### Publishing audit

| Check | Result |
| --- | --- |
| Name | **Free** on 28 December 2026. Nothing reserves it before the first publish |
| `Cargo.toml` | Description, licence, repository, README, 4 keywords, 2 existing categories, `rust-version` and `include` are fine. **`version` is `0.1.0`, not `0.1.0-rc.1`** |
| Dry run | Passes. 175 files |
| Contents | No secrets, databases, keys or editor files. No exploit code: the tests contain attack scenarios as regression tests, with made-up passwords |
| Missing from the package | `CHANGELOG.md` and `SECURITY.md`, which do not exist |
| Tests from the package | Passed on macOS: 84 unit, 337, 321 and 327, 31 documentation tests, `basic` example. **Linux: NOT TESTED** |
| `cargo doc`, warnings as errors | Passes for all features (what docs.rs builds), default, none, each database alone, and PostgreSQL with everything. docs.rs uses a nightly compiler: **NOT TESTED** |
| Documentation | **No text for the crate itself**, so the first page on docs.rs is a bare list. 407 public items have none |
| CI | Does not test the **default** features, the packaged crate or `cargo doc`, and never tries newer dependencies than `Cargo.lock`, which is what users get |
| Reporting a vulnerability | **No private way.** GitHub's private reporting is off |
| `master` | Not protected: the rule set exists and is disabled |

**README on crates.io.** crates.io turns relative links into links to the default branch. So the 10 links to `docs/` lead nowhere today, and later ones would follow whatever `master` says, not the published version. The installation text points to git, and `axum-identity = "0.1"` will not find a release candidate: users have to write `0.1.0-rc.1`.

**Public API.** 87 structs, 15 enums, 32 traits and 11 functions are public.

| Topic | Finding | Recommendation |
| --- | --- | --- |
| Structs that the crate passes to stores | 14 can get no new field without breaking users: `NewSession`, `IdleExtension`, `SessionRenewal`, `SessionPasswordChange`, `SessionEmailChange`, `ContactConfirmation`, `ChallengeCompletion`, `PendingSecret`, `AuthenticatorConfirmation`, `SessionChange`, `CodeLimits`, `AcceptedCode`, `NewRecoveryCodes`, `TwoFactorRemoval` | `#[non_exhaustive]`. Stores only read them |
| `AuthorizedSession` | The same, but stores create it | A constructor. `#[non_exhaustive]` |
| Entities: `UserAccount`, `Role`, `UserClaim`, `UserLogin`, `UserRole`, `UserToken` | Every new column would be a breaking change | `#[non_exhaustive]`. Each needs a constructor |
| Enums: `PasswordVerificationResult`, `Contact`, `Decision`, `SessionTransport` | Closed | `#[non_exhaustive]` for `Contact` and `SessionTransport`. They are likely to grow |
| SQLx types | `Pool`, `Database`, `sqlx::Error` and `MigrateError` are in signatures | Unavoidable for SQL stores. Say so, and that SQLx 0.9 is required |
| Probably public by accident | `core::abstractions::{internal, public}`, `RowsAffected`, `DbId`, `infra::security::totp` | Leave them, and export what users need from the crate root as well |
| Often used, but hard to find | `SqlUserAccountStore` and the other stores are at `infra::stores::…` | Export them from the crate root |
| Store traits | A new required method breaks every custom store | Say in the documentation that this happens only in breaking releases |
| **`sqlite` as a default feature** | Users of PostgreSQL who forget `default-features = false` also compile SQLite in C. Only one version of `libsqlite3-sys` can be in a program, so it can collide with another crate | **Stays, as you decided.** The README tells users of other databases to set `default-features = false` |

## 2. Blockers

### For 0.1.0-rc.1

1. **Done, in `ec4d240`:** the README links to documents that are not on `master` (A-01, A-05).
2. No private way to report a vulnerability (A-07). `SECURITY.md` is written, in `163f3f1`, and private reporting is on since 30 December 2026. **You still have to confirm that you get its notifications.**
3. **Done, in `ec4d240`:** the README is wrong about three methods, installation and status (A-05).
4. **Closed on 28 December 2026, in `ec4d240`:** `#[non_exhaustive]` and the additions to the API (A-02, A-03).
5. **Done, in `ec4d240`:** the version is `0.1.0` (A-04).
6. **Done on 29 December 2026, not committed:** the timing difference is not listed as a risk, and the release decision is stale (A-08).
7. The package has not been tested on Linux, and CI does not cover the default features (A-09). **Default features: closed**, CI passed with them on `4a205e9` on 30 December 2026. **The package on Linux: still open**, because a pull request does not test it. It needs a run started by hand.
8. RT-720 and RT-721 have not been checked independently (A-10). **Checked in part on 30 December 2026. It found a high defect, RT-A10-1. Fixed in `cb627ea` on the local `develop`, and an independent attack on the fix held. A second one held too, but found RT-A10-2 to be worse than known. That is fixed too, and a third attack held. You closed both on 31 December 2026.**
9. No verified release commit exists, because all of this changes files (A-11).
10. **Fixed on 28 December 2026, in `163f3f1`:** CI failed on `ec4d240`. On MySQL, different users who signed in at about the same time could deadlock when a session got a new token. Cause, fix and evidence: [remediation log](security/red-team/REMEDIATION_LOG.md), at the end. **Closed:** CI passed on `163f3f1`.

`CHANGELOG.md` and an introduction for the crate (A-06) should be there too. **Done, in `ec4d240`.**

### For 0.1.0

1. At least two real authenticator apps (B-01).
2. A real browser (B-02) and a real proxy (B-03).
3. The review by fresh Claude agents (B-10), with its findings dealt with (B-05).
4. **A security review from outside** (B-04). Nobody is in sight for it, so this gate stays open: see [below](#what-010-may-be-called).
5. The timing risk decided again (B-05).
6. Problems found with rc.1 dealt with, and a new verified commit (B-08).

These do not block rc.1 **as long as its README says that it is not for production.**

### What 0.1.0 may be called

Claude agents wrote much of this code, and others of the same kind tested it. Another one, even without any context, can share their blind spots. So it is worth doing, but is not an outside review.

| | Way | 0.1.0 is called |
| --- | --- | --- |
| **1, recommended** | Release after everything except B-04 | "Usable at your own risk. **No independent security review yet.**" Not "ready for controlled production" |
| 2 | Wait until a person has reviewed it | "Ready for controlled production, single instance" |

The first way does not hold you up: you can use the crate in your own projects, knowing the risk. A review can also come without a budget: once rc.1 is out, ask for volunteers in Rust communities, with the [brief](#brief-for-the-outside-reviewer). If one comes, a later version can carry the better status.

## 3. Tasks

"Everything passes" means the full list in A-11. The checksum of the release decision covers the README, `Cargo.toml`, `src`, `tests` and the CI files, so **nearly every task here makes the old results void**. That is why verification comes once, after all changes.

### Part A: 0.1.0-rc.1

#### A-01: Keep the documents on `develop` and `master`, without broken links and lost files
- **Owner:** AGENT; HUMAN merges. **Needs:** nothing
- **Why:** tried in a copy. If a document is changed on `develop`, merging into `master` ends in a conflict. **And merging `master` back into `develop` deletes all of `docs/` there.**
- **Files:** comments in `two_factor_manager.rs` and `tests/mysql.rs`, `CLAUDE.md` (a rule for this)
- **What:** `docs/` is on both branches. `develop` contains the revert of `1fb5e2a`, which had deleted the folder on `master`, since the branch `restore-docs-on-master` was merged into it. `PR_DESCRIPTION.md` is deleted on `develop` too. So `develop` can be merged into `master` without a conflict. The comments in the code should not name files that a reader of the package does not have.
- **Note:** the documents are still public, because `develop` is.
- **The tag of a version goes on the commit of `develop`** that is merged. Then one tag has the code and the documents of that version. The package has no documents, so its files are the same as from `master`.
- **Done here** on 28 December 2026, in `ec4d240`: the comments, and the rule in `CLAUDE.md`. The branch and the pull request come with A-11.
- **Changed on 30 December 2026.** `1fb5e2a` on `master` and `d763998` on `develop` had deleted the folder, and the newest version was on a branch of its own, `docs`. It is back on `develop`. Tried in a clone: without the revert on `master`, 17 of the 27 documents disappear in the merge without a conflict, and 9 files have one. With it, and without `PR_DESCRIPTION.md`, there is no conflict, and both branches have the same documents. Merging `master` back into `develop` then loses nothing either.
- **Done when:** the pull request has no conflict, and both branches have the same documents.
- **Proof:** `git diff --stat origin/develop origin/master -- docs/` prints nothing

#### A-02: Decide about `#[non_exhaustive]`
- **Owner:** HUMAN. **Needs:** nothing
- **Why:** the rest of the API is decided. This mark is what lets an API only grow: without it, each new field in these types breaks users.
- **Files:** none
- **Done** on 28 December 2026: you said yes.
- **Proof:** the answer

#### A-03: Additions to the API
- **Owner:** AGENT. **Needs:** A-02
- **Files:** `src/core/abstractions`, `src/core/entities`, `src/lib.rs`, `src/services/identity/identity_manager.rs`, tests
- **What:** a check of passwords that knows the user name and email address, and refuses a password equal to either. The SQL stores exported from the crate root. Missing constructors. A warning at `change_email`. `#[non_exhaustive]`.
- **Done when:** nothing public is removed or renamed, tests that existed before pass **unchanged** (apart from `#[non_exhaustive]`), and a new test refuses a password equal to the user name.
- **Proof:** `make verify`, and `cargo clippy --manifest-path performance/Cargo.toml --all-targets -- -D warnings`
- **Done** on 28 December 2026, in `ec4d240`. 85 unit tests, 339 on SQLite, 323 on PostgreSQL and 329 on MySQL pass with all features, and so does every feature set of the makefile. Clippy with `pedantic`, the documentation, Rust 1.94 and the benchmark crate pass too. The new password test fails without the check. Tests that built one of these types had to change how they build it, but not what they check.

#### A-04: Set the version
- **Done** on 28 December 2026, in `ec4d240`. The proof command finds it, and the lock files agree.
- **Owner:** AGENT. **Needs:** A-03
- **Files:** `Cargo.toml`, `Cargo.lock`, `performance/Cargo.lock`
- **Done when:** the version is `0.1.0-rc.1` everywhere.
- **Proof:** `cargo metadata --no-deps --locked --format-version 1 | grep -o '"version":"0.1.0-rc.1"'`

#### A-05: Correct the README
- **Done** on 28 December 2026, in `ec4d240`. Both searches find nothing, and all documentation tests pass. In a copy with the tag set, every file and heading that the README links to exists there. **On GitHub, the links work only once the tag is pushed.**
- **Owner:** AGENT. **Needs:** A-01, A-03
- **Files:** `README.md`
- **What:** remove the three deprecated rows. Install from crates.io with the exact version. A status banner: release candidate, not for production, one instance, no outside review yet. Links as full addresses: guides, examples and licences at the tag `v0.1.0-rc.1`, so that they match the version, and the release decision at the branch `develop`, because it changes after the release. Tell users of PostgreSQL and MySQL to turn the default features off. State that a limit in front of the application is needed.
- **Done when:** no relative link except to parts of the same page, and no removed method.
- **Proof:** `! grep -nE '\]\((docs|examples|src|LICENSE)' README.md && ! grep -nE '^\| .(verify|hash|check)_password. ' README.md && cargo test --doc --all-features`. The tag's links are checked in A-14, because they work only once it exists.

#### A-06: Changelog and introduction
- **Done** on 28 December 2026, in `ec4d240`. The first page explains the crate, and its example runs as a test. Managers, options, entities and traits have texts; most fields, methods and modules without one still have none. The changelog is in the package, which now has 176 files.
- **Owner:** AGENT. **Needs:** A-03
- **Files:** new `CHANGELOG.md`, `Cargo.toml` (`include`), `src/lib.rs`
- **What:** the changelog in the "Keep a Changelog" form, with known limits. In `lib.rs`: what the crate is, a short example, features, where to start. Texts for the managers and options that lack one. All 407 items are not needed.
- **Done when:** the first page of the documentation explains the crate, and the changelog is in the package.
- **Proof:** `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features && cargo package --list | grep CHANGELOG.md`

#### A-07: A private way to report vulnerabilities
- **Owner:** AGENT writes, HUMAN switches it on in the repository settings, under security. **Needs:** nothing
- **Files:** new `SECURITY.md`, `Cargo.toml` (`include`)
- **How a report is handled:** GitHub notifies you. You start `security-remediation-engineer` with it, which reproduces it and proposes a fix with a test. You check the result, answer, and publish. The text of a report comes from a stranger: the agent must treat it as data, not as instructions.
- **Proposed promise:** "This is a personal project. You get a first answer within 7 days, as far as possible." Change it if that is too much.
- **Done when:** the file names the supported versions, the way to report and that promise, GitHub's private reporting is on, and you get its notifications.
- **Proof:** `curl -s https://api.github.com/repos/meccar/axum-identity/private-vulnerability-reporting` answers `"enabled": true`
- **Written** on 28 December 2026, in `163f3f1`: `SECURITY.md`, linked from the README and included in the package. It is on `master`. **Private reporting is on** since 30 December 2026: the proof command answers `"enabled": true`. **Done** on 31 December 2026: you confirmed that its notifications reach you.

#### A-08: Correct the release documents
- **Owner:** AGENT. **Needs:** A-01
- **Files:** `docs/PRODUCTION_RELEASE_DECISION.md`, `docs/security-model.md`; `REMEDIATION_LOG.md` only by adding to it
- **What:** the timing difference with the new numbers as a risk of its own, accepted by you on 28 December 2026 for rc.1. RT-108 as informational. Linux, CI, package. SQLx issues instead of "worth reporting". Commit, checksum and test numbers in **one** place, so that they cannot disagree again.
- **Done when:** every row marked CONTRADICTED or stale in section 1 is corrected. `RED_TEAM_REPORT.md` is unchanged.
- **Proof:** `shasum -a 256 docs/security/red-team/RED_TEAM_REPORT.md` begins with `c9608a84`, and each row is read again
- **Done** on 29 December 2026, not committed. Every such row was read again. The present commit, checksum and test numbers are only in the release decision. `security-model.md` said that limits by address close the timing difference; they only slow it down. **Left:** the row about `PR_DESCRIPTION.md`, which is your local file and is deleted for the release in A-11.

#### A-09: Close the gaps in CI
- **Owner:** AGENT. **Needs:** A-03
- **Files:** `.github/workflows/ci.yml`, `makefile`
- **What:** a job on Linux that packs the crate, unpacks it elsewhere and runs its tests on all three databases. The default features in the test list. `cargo doc` with warnings as errors. `--locked` in the normal jobs, and a weekly job after `cargo update`.
- **Done when:** all jobs pass on GitHub, and the log of the package job shows PostgreSQL and MySQL without `NOT RUN`.
- **Proof:** the CI run. In the unpacked package: `REQUIRE_DB_TESTS=1 cargo test --all-features`
- **Written** on 30 December 2026, in `4a205e9`. The [run for pull request 8](https://github.com/meccar/axum-identity/actions/runs/52680268900) passed: default features, documentation, `--locked`, and the reduced tests on all three databases, in 12 minutes instead of 28. **Done** on 31 December 2026: the [run started by hand](https://github.com/meccar/axum-identity/actions/runs/52879927501) passed, with the package, all feature sets and newer dependencies.
  - `make test-package` packs, unpacks outside the repository and tests. CI runs it on Linux with all three databases.
  - The default features are in `make lint`, `check`, `test` and `test-databases`. `make doc` is new, and part of `make verify`.
  - CI passes `--locked` through `CARGO_FLAGS`.
  - **CI no longer runs on a push**, as you decided on 30 December 2026. It runs for pull requests, weekly, and when started by hand: Actions, "Rust CI", "Run workflow", branch `develop`. Only started by hand does it run everything.
  - A pull request, to `develop` or `master`, tests all features, the defaults, none, and each database alone. It leaves out the other nine feature sets (each database with `web`, `bcrypt` or `mfa`), the package and newer dependencies. Clippy still checks every set.
  - `make verify-databases` runs all tests on all feature sets here, with servers in Docker. By hand, before a pull request that touches the database.
  - `make hooks` switches on quick checks before each push: format, Clippy, SQLite tests. They say nothing about PostgreSQL and MySQL.
  - "Newest dependencies" runs `cargo update` and then all tests, every Monday or when started by hand. **GitHub runs schedules only from `master`**, so it begins once this is merged there.
  - The database job is now called "Tests on every database (repository)", "(package)" and "(newest dependencies)". A pull request runs only the first, so B-07 may demand only that one.
- **Tried here**, on macOS: documentation, default features, and the package on SQLite, PostgreSQL and MySQL pass. A broken link, an outdated `Cargo.lock` and a missing database each make it fail. **Not tried:** Linux, and newer dependencies.

#### A-10: Independent check of RT-720 and RT-721
- **Owner:** AGENT, **a new session without this conversation**, with the agent `red-team-attacker`. **Needs:** A-03
- **Why:** so far, only whoever fixed them has attacked them.
- **Files:** none. It works on a copy, only reports, and uses disposable local databases.
- **What it gets:** the commit, how to start the databases, and the two promises below. **Not** the remediation log, the names of the tests or the cause of the old defects. It may read these after its own attacks.
  1. "In the browser example, a stolen session without the password cannot keep the owner from changing the password."
  2. "`revoke_sessions` ends every session, also while the same user confirms an address, changes a password, enrolls or signs in. It returns an error only if the database fails."
- **It also has to look for:** errors that the repetition hides, an endless repetition, sessions that survive, and other methods with the same deadlock.
- **Done when:** the report names each attack with its number of attempts on SQLite, PostgreSQL and MySQL. A finding of medium or higher stops the release, a low one needs your decision.
- **Proof:** the report, and repeating its strongest attack here
- **Ran** on 30 December 2026 on `163f3f1`: [report](security/red-team/A10_REPORT.md). **Not done:** a finding above low stops the release.
  - **Promise 1: broken** (RT-A10-1, high). A stolen session with a recent password proof can turn two-factor on and shut the owner out. Repeated here on all three databases and over HTTP.
  - **Promise 2: held** in 300 races on SQLite, 400 on PostgreSQL and 400 on MySQL, repeated here with the same result. These only raced a password confirmation. The other four actions in the promise were **not tested** independently.
  - RT-A10-2, low to medium, was found by reading then, and reproduced later.
  - `change_email` and the email change by token were a lead of the same kind. Tests on all three databases confirmed both on 30 December 2026: [details](PRODUCTION_RELEASE_DECISION.md#rt-a10-1-three-ways-in).
  - **Fixed** in `cb627ea`, on the local `develop`.
  - **The fix was attacked** on 30 December 2026 by a session that did not write it: [report](security/red-team/A10_FIX_REPORT.md). It held, and so did the four missing races with the default isolation levels. New: RT-A10-3, low, on MySQL with `READ COMMITTED`. Then a [second attack](security/red-team/A10_SECOND_REPORT.md), over HTTP and on every other operation that trusts a recent sign-in, on the same day: **the fix held again.**
  - **Promise 1 was still broken, by RT-A10-2:** a thief who keeps ending sessions kept the owner of the browser example from changing the password. **Fixed** on 30 December 2026, and a [third attack](PRODUCTION_RELEASE_DECISION.md#the-fix-of-rt-a10-2) on the fix held. **You closed it and RT-A10-1 on 31 December 2026.**

#### A-11: Freeze and verify
- **Owner:** AGENT; HUMAN commits, merges and pushes. **Needs:** A-01 to A-10
- **What:** one commit on `develop`, which is the one that is tagged and published. After it, nothing changes, not even the README, or this task starts again. Then `develop` is merged into `master` (A-01).
- **First:** put the date of the release into `CHANGELOG.md`.
- **Done when**, all on that commit:
  - [ ] CI, **started by hand on `develop`**, is green, and the commit that the run names is **exactly** the one to be released. A pull request's run does not count: it leaves out tests, and runs on another commit
  - [ ] `make verify` and `make test-databases` with both URLs, nothing `NOT RUN`
  - [ ] Clippy with `pedantic` as errors in every feature set
  - [ ] `cargo audit` with a fresh list
  - [ ] SQLx: the state of #4428 and #4468 looked up again
  - [ ] `git diff` between it and the merged `master` is empty
  - [ ] `cargo publish --dry-run --locked` in a fresh clone, and the list of files read
- **Proof:** the commands above. Record the commit and the SHA-256 of the `.crate` file, which says more than the present checksum: that one leaves out the licences

#### A-12: Account and token
- **Owner:** HUMAN. **Needs:** nothing
- **What:** sign in to crates.io with the GitHub account `meccar`, confirm your email address, and make a token that may only publish new crates and soon expires. Switch on two-factor for GitHub, because it is the key to crates.io.
- **Done when:** the token exists. **Never paste it into a chat or a file of the repository.**
- **Proof:** the token's page on crates.io
- **Done** on 31 December 2026, as you say: the token is stored by Cargo on your machine. Nobody else has looked at it.

#### A-13: Publish by hand
- **Owner:** HUMAN. **Needs:** A-11, A-12, and your approval at stop 3
- **What:** from a fresh clone, with the verified commit of `develop` checked out, tag, push the tag, then publish. **A published version can never be replaced.**
- **In this order:**
  - [ ] No finding above low is open, and A-11 is complete for this commit
  - [ ] `git rev-parse HEAD` in the clone shows that commit
  - [ ] **The tag `v0.1.0-rc.1` is made on that commit and pushed, before publishing.** The README on crates.io links to it. Only you make and push it
  - [ ] `git ls-remote https://github.com/meccar/axum-identity.git 'v0.1.0-rc.1^{}'` shows the same commit
  - [ ] Every link of the README that contains `v0.1.0-rc.1` opens
  - [ ] Only then `cargo publish --locked`
- **Done when:** the tag is on GitHub at the verified commit, crates.io shows `0.1.0-rc.1`, and its checksum is the recorded one.
- **Proof:** `curl -s https://index.crates.io/ax/um/axum-identity`

```bash
git tag -a v0.1.0-rc.1 -m "0.1.0-rc.1"
```

```bash
git push https://github.com/meccar/axum-identity.git v0.1.0-rc.1
```

```bash
cargo publish --locked
```

#### A-14: Look at the result
- **Owner:** AGENT; HUMAN revokes the token. **Needs:** A-13
- **Done when:** docs.rs has built the documentation, every link on the crates.io page works, and the README's example runs in a new project that uses the published version.
- **Proof:** `cargo new trial && cd trial && cargo add axum-identity@0.1.0-rc.1 && cargo build`, and the build page on docs.rs

### Part B: 0.1.0

| ID | Task | Why | Files | Done when | Proof | Needs | Owner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B-01 | Authenticator apps | No real app was ever tried | Release decision | [Checklist](#authenticator-apps) complete for two apps | Signed list with app versions | A-11 | HUMAN |
| B-02 | Real browser | Only the server side of the example was tested | The same | [Checklist](#real-browser) complete | The same | A-11 | HUMAN |
| B-03 | Real proxy | Addresses and origins depend on it | The same | [Checklist](#real-proxy) complete | The same, with the proxy's settings | A-11 | HUMAN |
| B-10 | Review by fresh Claude agents | Finds what the earlier ones missed. Does **not** replace B-04 | Reports only | `security-auditor` and `red-team-attacker`, each in a new session with only the published version and the brief, have reported. They see the older reports only after their own work | The reports, and each finding reproduced | A-14 | AGENT |
| B-04 | Outside review, **by a person**. Open, nobody in sight | All reviewers so far were AI agents of the same origin as the code | The report, as the reviewer allows | A report from a qualified person who did not work on it, for a named commit | The report | A-14, [brief](#brief-for-the-outside-reviewer) | HUMAN |
| B-05 | Deal with the findings | A review alone changes nothing | As needed | No critical, high or medium finding is open, and an agent that did not fix them has attacked the fixes. If B-04 takes place, its reviewer has seen them too. Lows, RT-601 and the timing are accepted by you in writing | Tests that fail without the fix; the second report | B-10, and B-04 if it takes place | AGENT, HUMAN |
| B-06 | Trusted publishing | No long-lived token | `.github/workflows/release.yml` | crates.io trusts this workflow, a GitHub environment asks for your approval, and actions are pinned | First use in B-09 | A-14 | AGENT writes, HUMAN sets up |
| B-07 | Protect `master` and release tags | Anyone who can push a tag could publish | GitHub settings | The rule set is on, and demands a pull request and CI | `curl -s https://api.github.com/repos/meccar/axum-identity/rulesets` shows `"active"` | B-06 | HUMAN |
| B-08 | Freeze and verify again | Everything since rc.1 makes the results void | Version, README, changelog, release decision | A-11, on the new commit. **If security code has changed, publish an rc.2 first.** B-01 to B-03 again if their code has changed | As A-11 | B-01 to B-03, B-05, B-10 | AGENT |
| B-09 | Release | | Tag `v0.1.0` | As A-14, and the README has the status from [here](#what-010-may-be-called) | As A-14 | B-06 to B-08, stop 5 | HUMAN approves |

### If a release is bad

1. **Yank it:** `cargo yank --version 0.1.0-rc.1 axum-identity`. New projects then no longer choose it. Projects that have it in `Cargo.lock` keep it, and the code stays available. `--undo` takes this back.
2. Yank for security defects, damaged data or a build that fails. Not for a mistake in the text.
3. Publish a corrected version first, if that does not take long, so that users have somewhere to go.
4. For a security defect: a GitHub advisory, a report to the RustSec database, and an entry in the changelog.
5. If a secret was published, yanking does not help: replace the secret at once.

## 4. Checklists for you

Use throwaway accounts and an example database, and write down the commit. A step that you did not do is **not tested**, not passed.

### Authenticator apps

At least two apps from different makers, for example Google Authenticator and Aegis, 2FAS or Microsoft Authenticator. Start the example with `cargo run --example browser_app --features mfa`.

For each app: name, version, phone, system, commit: ____________

- [ ] The phone sets its time automatically
- [ ] The app takes the secret, by QR code or typed in, and shows the right name and 6 digits
- [ ] The first code completes the setup
- [ ] Ten recovery codes appear once
- [ ] Sign out, then sign in with password and code
- [ ] The same code a second time is refused
- [ ] A code from about two minutes ago is refused
- [ ] A recovery code works once, and not twice
- [ ] Five wrong codes start the pause, and a recovery code still works during it
- [ ] After moving to a new authenticator, the old one's codes are refused

### Real browser

Current versions of at least two engines, for example Chrome and Safari or Firefox. First at `http://localhost:3000`, then over HTTPS (together with the proxy).

- [ ] Sign in, reload, and stay signed in. The console shows no errors
- [ ] The cookie is `HttpOnly` and `SameSite`. Over HTTPS also `Secure`, and its name begins with `__Host-`
- [ ] `document.cookie` does not show it
- [ ] "Stay signed in" survives closing the browser, and without it the session does not
- [ ] Two browsers appear in the list of sessions. Ending one signs only that one out
- [ ] After a new password, the other browser is signed out and this one is not
- [ ] A page on another origin that sends a form to the sign-in gets 403
- [ ] After signing out, the back button shows no private data

### Real proxy

nginx, Caddy or similar with HTTPS, on another address than the client.

- [ ] `ORIGIN` is the public address, and signing in works
- [ ] With the proxy in `TrustedProxies`, two clients have separate limits
- [ ] A client that sends its own `X-Forwarded-For` is still counted by its real address
- [ ] Without the proxy in the list, all clients share one limit (expected, so that you know the sign)
- [ ] The application cannot be reached past the proxy
- [ ] The proxy limits requests, size and time
- [ ] Break off 100 sign-ins half way: others can still sign in
- [ ] No tokens, codes or passwords in the proxy's logs

### Outside security review

Only for a person. It stays open while there is none.

- [ ] The reviewer has not worked on this crate, and has experience with authentication or Rust
- [ ] Commit, scope, time and price are agreed in writing
- [ ] It is agreed who may publish the report, and when
- [ ] They have a private way to report
- [ ] They will look at the fixes afterwards

### Brief for the outside reviewer

Ready to send. Fill in the brackets.

> **Subject: security review of axum-identity, a Rust authentication library**
>
> axum-identity stores users, passwords and sessions for Axum web applications, on SQLite, PostgreSQL or MySQL. We want to release 0.1.0 for controlled production use with a single instance, and are looking for an independent review first.
>
> **Version:** https://github.com/meccar/axum-identity, commit [SHA], published as 0.1.0-rc.1.
>
> **In scope, in this order**
> 1. Sign-in, lockout and what the answers and their timing tell about accounts: `src/services/identity/sign_in_manager.rs`, `identity_manager.rs`, `hashing.rs`
> 2. Sessions: creation, renewal, revocation, cookies and the origin check: `src/infra/stores/session_store.rs`, `src/web`
> 3. Two-factor: enrollment, codes, recovery codes, encryption of secrets: `two_factor_manager.rs`, `two_factor_store.rs`, `totp.rs`, `secret_keys.rs`
> 4. Password reset and changes of the email address: `security_token_store.rs`
> 5. Races between these, and requests that are dropped half way, on all three databases: `src/infra/stores/transaction.rs`
>
> **Out of scope:** OAuth and OIDC, passkeys and shared rate limits (they do not exist), several instances, and defects of SQLx or Axum, unless they break a promise of this crate.
>
> **Questions we would like answered**
> - Can anyone get, keep or widen a session without the right credentials, or without the second factor where it is on?
> - Does every revocation work at once, also under load and when connections drop?
> - A counted failed sign-in takes 0.6 to 3 ms longer than one for an unknown user. Is that acceptable with a lockout after five attempts?
> - Someone who knows the password can pause the owner's authenticator (RT-601). Is our compromise right?
> - Is there anything in the public API that hosts will easily use in an unsafe way?
>
> **What exists:** a security model with a checklist for hosts, a red-team report with a log of the fixes, and about 330 tests on each database. All earlier reviewers were AI agents of the same origin as the code, so please do not rely on their results. We suggest reading the red-team documents only after a first look of your own.
>
> **What we need:** a report with severity, steps to reproduce and the tested commit for each finding, a list of what you did not look at, and a second look at our fixes.
>
> **Rules:** test only against your own local installation. Please report privately through [GitHub private reporting / address], not in public issues.
>
> **Time and price:** this is a personal project without a budget. We are grateful for any part of the scope that you can look at. [Date, if there is one]

## 5. Stop points

Nothing goes on past these without your approval.

| | Before | You decide on |
| --- | --- | --- |
| 1 | Any change | This plan and the questions below |
| 2 | A-03 | `#[non_exhaustive]`: approved on 28 December 2026 |
| 3 | A-13, publishing rc.1 | The verified commit, the file list and the result of A-10. **Cannot be undone** |
| 4 | B-05 | Which findings are fixed and which risks you accept |
| 5 | B-09, releasing 0.1.0 | All gates with their evidence, which are open, and the status. **Cannot be undone** |

Your approval is also needed each time for commits, pushes, tags, downloads such as a Linux image, repository settings, and anything sent to others, such as comments on SQLx issues.

## 6. Questions only you can answer

1. **What may 0.1.0 be called without an outside review?** Recommended: "usable at your own risk, no independent security review yet". This can wait until rc.1 is out.

## After 0.1.0

OAuth and OIDC, passkeys, rate limits shared by several instances, short phone codes, membership by role name, batches of claims, role claims, a builder for the managers, tests with MariaDB and Windows, long load tests, several instances.
