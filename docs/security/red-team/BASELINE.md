# Red-team baseline (P-02, phase 0)

Recorded on 27 December 2026, before any attack and before any change to code. This page is a record: later results are added to other documents, not written over this one.

**In short:** all checks that could run here pass on this exact state. That says nothing yet about attacks nobody has tried. Four statements in the existing documents turned out to be wrong or out of date, and one API trap was not documented: see [Claims checked](#claims-checked).

## The state under test

| | |
| --- | --- |
| Commit | `7c697ffe64c5a946fae1acbe0a0307848b55c14e`, branch `develop`, the same as `axum-identity/develop` |
| Working tree | **Not clean**: 37 files differ from the commit (performance work P-01, fixes of IMP-1 and IMP-5, documents). So this state has no SHA |
| Checksum of the code | `be3eaf04ec90acb6b544650d796be9598e5c4421847953036526f26c2701f4f5`, the same before and after the test run |
| `Cargo.toml` | SHA-256 `c36457079e6a2dc9fd8656b56d77e5b7f38a0956646e773c00a82662c30e5c04` |
| `Cargo.lock` | SHA-256 `63d452a40cdd2dc7476e1055b38ffe8e5d56e93200b75c954fd679c5e071bf8f` |
| `src/lib.rs` | SHA-256 `1c3f9959ea57d32fa0e9b7ec01dddad155dd6bd867b0e8f09df2defef0950aeb` |
| CI workflow | SHA-256 `57f52e1bd10e571051a0d5de454cd2d064d257e2e2d2116e278577a227e6a651` |

The checksum covers `src`, `tests`, `examples`, `migrations`, `README.md`, the manifests and the build and CI files. It does not cover `docs` or `performance`. To compute it:

```bash
git ls-files -co --exclude-standard -- src tests examples migrations Cargo.toml Cargo.lock build.rs makefile README.md .cargo rust-toolchain.toml .github | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256
```

## Environment

| | |
| --- | --- |
| Rust | 1.100.1, pinned in `rust-toolchain.toml`. Oldest supported: 1.94, checked with 1.94.1 |
| Platform | `aarch64-apple-darwin`, Apple M1, 8 cores. CI uses `ubuntu-latest` |
| Features | `default = sqlite, bcrypt, web`; also `postgres`, `mysql`, `mfa` |
| Feature sets tested | All; none; `sqlite`; `postgres`; `mysql`; `sqlite,web`; `sqlite,bcrypt`; `sqlite,mfa` |
| **Feature sets not tested** | `postgres` or `mysql` with one of `web`, `mfa`, `bcrypt` alone. With all features together they are tested |
| PostgreSQL | 17.11 in a local container |
| MySQL | 8.4.13 in a local container, `REPEATABLE-READ`, strict mode, server collation `utf8mb4_0900_ai_ci` |
| SQLite | 3.54.1, bundled by `libsqlite3-sys` 0.40.0 |
| Test databases | One for each test, created and dropped by it. `REQUIRE_DB_TESTS=1`, so a missing server fails the run |

## Results on this state

| Check | Result |
| --- | --- |
| `make format-check lint check` | Passed |
| Clippy `pedantic`, warnings as errors | Passed |
| `cargo doc --all-features`, warnings as errors | Passed |
| `make check` with Rust 1.94.1 | Passed |
| `make test-databases` | Passed: 0 failed, 0 ignored, 0 "NOT RUN" |
| `cargo audit --no-fetch`, library and `performance/` | Passed. **The advisory list is from 7 December 2026** |
| `cargo package --offline --allow-dirty`, with a build of the packaged crate | Passed, 214 files |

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

**CI:** run 51931496558 on GitHub succeeded on 26 December for commit `7c697ff`. **It did not see the uncommitted changes.** For the state under test, CI is NOT TESTED.

## Claims checked

The audit was compared with the code by reading, and with the run above. A second, independent reading compared README, feature matrix and architecture with the public API.

### Confirmed

- Every test count and check in the results table of the [audit](../../release-readiness-audit.md).
- REL-1: both licence files are missing.
- REL-2: the package contains `identity.db`, `rust-analyzer.check.command/`, `.claude/`, `.vscode/`, `CLAUDE.md`, `PR_DESCRIPTION.md`. `identity.db` has 0 bytes, so it leaks nothing.
- REL-3: `auto_migrate`, `IdentityConfig` and the options of `IdentityBuilder` are never used.
- REL-4: without a database URL the tests print `NOT RUN` and pass (`tests/common/mod.rs`).
- REL-5: `docker/compose.yml` does not exist.
- IMP-1 and IMP-5 are fixed in the working tree, with tests, **but not committed**.
- No session is returned by the sign-in API without a password, a live session or a challenge, as far as reading shows. Attacking that is the next phase.

### Wrong, out of date or missing

| ID | Statement | What the code does |
| --- | --- | --- |
| B-1 | Audit: "`authenticate` returns no user if a second factor is due" | **It does return the user**, with `RequiresTwoFactor` (`SignInAttempt::user`). `create_session` refuses that user, so this alone starts no session. A host with sessions of its own that looks only at `user` would skip the second factor. The API documentation warns of it |
| B-2 | Audit: the last green CI run is `abac764` | `7c697ff` is green as well |
| B-3 | README: `with_password_validator` "adds a check" | A second call **replaces** the first (`identity_manager.rs:151`), so a check for common passwords can vanish without a word |
| B-4 | README: a session ends after `session_idle_secs` without use | Not a persistent one: it has no idle limit |
| B-5 | [Ways to start a session](../../security-model.md#ways-to-start-a-session) claims to list everything | Missing: the store methods `issue_challenge` with `complete_challenge`, `renew_session`, and those that change a second factor or a password hash |
| B-6 | Not documented | `AddressLimit::suggested` with `PasswordChange` or `EmailChange` has no address limit, so that middleware lets everything through (`rate_limit.rs`) |
| B-7 | Architecture: `create` looks for duplicates before it hashes, and a race gives 500 | It hashes first, and a race gives 409 |

These documents are corrected in phase 5. B-3 and B-6 are candidates for findings and are attacked first.

### Not repeated in this phase

The audit also claims results that were measured by hand: a browser trial, a stopped PostgreSQL server, a restored backup, a repaired MySQL migration, a flood of 600 sign-ins, and faults put into the code. These are **carried over, not verified again**.

## Open findings at the start

| ID | Severity | State |
| --- | --- | --- |
| SEC-3 | Low, what is left | Open: hashes with other settings take another time; registration tells which names are taken |
| SEC-7, SEC-8 | Low, what is left | An address changes before the new one is confirmed; common passwords are blocked only by a check of the host |
| REL-1 | Blocks a release | Open |
| REL-2 | Medium, release only | Open |
| REL-3, REL-4, REL-5 | Low | Open |
| PD-1 | Decision | The crate `rsa` has an advisory. It matters only when OpenID Connect is built |

## Assumptions

- The host uses TLS, lists its proxies, limits requests, and follows the [checklist](../../security-model.md#checklist-for-host-applications). An attack that needs a mistake of the host is recorded all the same, and marked as the host's responsibility. **If the mistake is easy to make, it counts against the library.**
- Strangers cannot read or write the database. Attacks after a leaked database or backup are examined separately.
- Argon2, bcrypt, ChaCha20-Poly1305, SHA-2, SQLx, Axum and Tokio work as documented. Their use here is in scope, their insides are not.

## Out of scope

Third-party systems, real users, any network beyond this machine, OAuth and OpenID Connect, passkeys, phishing, and access to the server's memory.

## Observations about the repository

- `.claude/settings.json` and the three files in `.claude/rules/` are empty, so they set no rules.
- The main branch is `master`; there is no `main`.
- P-02 names `docs/security/security-model.md`. The file is `docs/security-model.md`, and it stays there: many links point to it.

# Attack plan

## Rules of the exercise

- Attacks run on a **copy** of this state outside the repository, against SQLite files and the two local containers. Nothing goes to another machine.
- The attacker changes nothing in the repository and only reports. Source of attacks that show something is kept until the remediation engineer has turned it into a regression test.
- An attack counts as **confirmed** only if it was run and its output is recorded. Otherwise it is a hypothesis.
- Each result names the databases it was tried on. Attacks that failed are recorded too.
- Timing is measured with interleaved samples and reported with its spread, not with single numbers.

## Trust boundaries

| Boundary | What crosses it | Decided in |
| --- | --- | --- |
| Client to web layer | Headers, cookies, forms, forwarded addresses | `src/web/{auth,csrf,cookie,limit}.rs` |
| Handler to manager | Names, passwords, tokens, codes, IDs | `src/services/identity/*` |
| Password known to signed in | `authenticate`, `create_session`, `start_challenge`, `complete_sign_in` | `sign_in_manager.rs`, `two_factor_manager.rs` |
| Signed in to freshly proved | `confirm_password`, `confirm_identity`, `fresh_proof_secs` | The same |
| Manager to store | Stamps, hashes, conditions in SQL | `src/infra/stores/*`, or a store of the host |
| Database to memory | Stored hashes, encrypted secrets, roles, claims | Hashers, `SecretKeys`, `Principal` |
| Library to host | Public store methods, `*_without_proof`, `Principal::new` | Documentation only |

## Four independent passes

Priority: **1** could take over an account or skip a factor, **2** could leak, block or mislead, **3** is hygiene.

### Pass 1: authentication and credentials (A, B)

| ID | Hypothesis | Priority |
| --- | --- | --- |
| H-101 | A sign-in that overlaps a password change, reset, deletion or lockout ends with a session for the old password | 1 |
| H-102 | A reset or confirmation token works twice, for another user, address or purpose, or after the stamp has changed | 1 |
| H-103 | Two hash upgrades and a password change in parallel bring an old hash back | 1 |
| H-104 | A second `with_password_validator` silently removes a check (B-3) | 2 |
| H-105 | Response times tell an unknown user from a locked one, a damaged hash, a bcrypt hash or the first counted failure | 2 |
| H-106 | A very long password at sign-in, where the policy does not apply, costs far more than a normal one | 2 |
| H-107 | A stored hash with extreme settings takes memory that the queue does not count | 2 |
| H-108 | Unicode, spaces or null characters in names lead to another account, on one database only | 1 |
| H-109 | Secrets appear in `Debug`, errors, or logs of SQLx | 2 |
| H-110 | Extreme options, such as 0 attempts or huge lifetimes, turn a protection off without an error | 2 |

### Pass 2: sessions, second factor, browser (C, D, E)

| ID | Hypothesis | Priority |
| --- | --- | --- |
| H-201 | Some order of public manager calls starts a session without the second factor | 1 |
| H-202 | One code or recovery code is accepted twice, across sign-in, `confirm_identity`, `disable` and enrollment at the same time | 1 |
| H-203 | More guesses fit in than the limits say, by mixing challenges, sessions and cancelled requests | 1 |
| H-204 | A stolen session with a known password changes the password or address without a second factor although one is set up | 1 |
| H-205 | A challenge or pending enrollment survives a password change, sign-out everywhere, or reset of two-factor | 1 |
| H-206 | A session outlives revocation, lockout, deletion or a stamp change that happens at the same moment | 1 |
| H-207 | A request from another site passes the origin check: missing, doubled or odd headers, WebSocket, `Both` transport, nested layers | 1 |
| H-208 | A planted, doubled or renewed cookie fixes a session or signs in as the attacker | 1 |
| H-209 | `require_confirmed_email` is bypassed with a session kept by `change_email` | 2 |
| H-210 | An encrypted secret moved to another user, or read with a wrong or old key, signs in or locks out | 1 |
| H-211 | A host that follows the examples but looks only at `SignInAttempt::user` skips the second factor (B-1) | 2 |

### Pass 3: authorization and databases (F, G)

| ID | Hypothesis | Priority |
| --- | --- | --- |
| H-301 | An empty or combined `Policy`, or an ID type that differs between layers, allows more than intended | 1 |
| H-302 | A role or claim matches by case, spaces or look-alike letters on one database only | 1 |
| H-303 | One user removes, moves or overwrites another's login, claim, role or token | 1 |
| H-304 | Text reaches SQL unbound: sort columns, conflict columns, identifiers, custom entities | 1 |
| H-305 | `bulk_upsert` overwrites an unrelated row through another unique key | 1 |
| H-306 | A stopped or parallel migration leaves a schema with weaker checks that still works | 2 |
| H-307 | A transaction dropped halfway leaves half a change, above all on MySQL | 1 |
| H-308 | A custom store that follows the traits' documentation loses a check that the SQL stores make | 2 |
| H-309 | Database errors carry personal data or secrets to the client | 2 |

### Pass 4: exhaustion, Rust, supply chain (H, I, J)

| ID | Hypothesis | Priority |
| --- | --- | --- |
| H-401 | Cancelled requests free their place while the hash still runs, or lose a place for good | 1 |
| H-402 | A flood of sign-ins stops routes that need no password: threads, connections, memory | 2 |
| H-403 | `AddressLimit::suggested` protects nothing for some actions (B-6) | 2 |
| H-404 | Many keys make the in-memory limiter forget a key under attack, or grow without end | 2 |
| H-405 | A forged `X-Forwarded-For` chooses the address or the limit of another client | 2 |
| H-406 | Unlimited tokens, sessions, claims or roles of one user make each request slow | 2 |
| H-407 | Input from outside causes a panic, an overflow, or work out of proportion | 2 |
| H-408 | Some set of features compiles without a protection it needs, above all `web` without `mfa` when a user has two-factor on | 1 |
| H-409 | A dependency has an advisory, or a build script or action not pinned by hash can change what is built | 2 |
| H-410 | The examples or the README teach something unsafe | 2 |

Each pass also looks for attacks that are not in these lists.

## What this exercise cannot settle here

| Item | Needs |
| --- | --- |
| Codes from two real authenticator apps | A person with a phone |
| CI on the final state | A commit and a push by the owner |
| A fresh list of advisories | Permission to download it |
| Licence files | The name of the copyright holder |
| Review from outside | Someone who did not take part in this work |
| Real proxy, real network, Windows, MariaDB, days of load | Other machines |

**Until these are settled, no result of this exercise can lead to more than "pre-release candidate".**
