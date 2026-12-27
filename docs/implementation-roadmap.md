# Implementation roadmap

**Progress:** R-01 to R-08, R-11 and R-12 are done, and the main parts of R-09, R-10, R-13, R-14, R-18 and R-20. No critical finding is open, and the only high ones left are about API design (R-16 to R-19) and missing features. R-15 is done as well. [What blocks a release](release-readiness-audit.md). P-01, performance, is done: [audit](performance-audit.md) and [benchmarks](performance-benchmarks.md).

The work request titled "R-09: Database integrity" covers R-12, R-13, R-14 and the first item of R-18 here. R-09 in this document is still "Manager rules". The work requests titled "R-10" cover SEC-3 and SEC-9, and then SEC-7, SEC-8, SEC-10 and SEC-18, but not IMP-5.

Based on an audit of commit `6e110b8` covering features, implementation, database, security, testing and API design.

Finding IDs point to the detail: SEC-* in [security-model.md](security-model.md), DB-* in [database-design.md](database-design.md), IMP-* in [feature-matrix.md](feature-matrix.md), API-* in [architecture.md](architecture.md).

## Summary

The crate signs users in, keeps sessions and protects Axum routes. It is not ready for production: medium findings are open, essential features are missing, and the API will still change. Work falls into five milestones.

| Milestone | Goal | Items |
| --- | --- | --- |
| 0. Safety net | Tests that notice when security breaks | R-01 to R-03 |
| 1. Safe core | No critical or high security or data defects in existing features | R-04 to R-11 |
| 2. Consistent storage | Same behaviour on all three databases | R-12 to R-15 |
| 3. Stable API | Breaking changes made before the first release | R-16 to R-19 |
| 4. Usable 0.1 | Tokens, roles, sessions and guards | R-20 to R-27 |

## How to read this

**Severity:** Critical = account takeover, or a core function that does not work at all. High = serious weakness or wrong result in normal use. Medium = limited or conditional. Low = minor.

**Complexity** is about scope and risk, not time:

| Size | Meaning |
| --- | --- |
| S | One area, no schema change, little or no public API change |
| M | Several files, or one schema or public API change |
| L | A new subsystem, or a change that cuts across layers and backends |
| XL | Several subsystems plus outside standards |

## Decisions needed

These change the design, so they are the maintainer's to make. Each has a recommendation.

| ID | Decision | Recommendation | Needed by |
| --- | --- | --- | --- |
| D1 | Type of `lockout_end` | Implemented as recommended, open to change until release: `Option<i64>` epoch seconds in `BIGINT` | R-05 |
| D2 | Keep `require_unique_email = false`? | Remove the option. Supporting it means dropping the unique index, and email lookup becomes ambiguous | R-09 |
| D3 | Support `Uuid` IDs? | **Decided:** removed. A host type that stores them as text works | R-15 |
| D4 | Keep the `T*` manager traits? | Remove them and use inherent methods. This changes a project convention | R-16 |
| D5 | How managers reach several stores | Decide between one combined store and a service that composes them. Role names and the principal need user, role and claim stores together | R-16 |
| D7 | Exact IDs on MySQL (DB-17)? | **Decided:** exact from the first migration, because nothing is released. [Existing databases](upgrading.md#ids-on-mysql) are moved | R-15 |
| D6 | Refresh tokens in 0.1? | Defer. Sessions already work as bearer tokens, and can be revoked | R-26 |

## Order and dependencies

```mermaid
flowchart LR
    R01[R-01 Test harness] --> R02[R-02 Manager tests]
    R01 --> R03[R-03 CI databases]
    R03 --> R04[R-04 Migration runner]
    R04 --> R05[R-05 lockout_end]
    R02 --> R06[R-06 Safe writes]
    R05 --> R06
    R06 --> R07[R-07 Lockout rules]
    R06 --> R09[R-09 Manager rules]
    R02 --> R10[R-10 Sign-in hardening]
    R04 --> R12[R-12 Schema]
    R06 --> R16[R-16 Manager shape]
    R09 --> R20[R-20 Confirmation tokens]
    R12 --> R21[R-21 Role names]
    R16 --> R21
    R08[R-08 Tokens, sessions, guards] --> R20
    R08 --> R24[R-24 Cookie sessions]
    R20 --> R27[R-27 Release]
    R21 --> R27
    R24 --> R27
```

Three orderings matter most:

1. **R-06 before R-07.** Turning lockout on by default (SEC-1) while SEC-5 is open would let anyone undo a password change by sending wrong passwords.
2. **R-04 before any new migration.** R-05 and R-12 add migrations, and a failed one can block other instances or need manual repair on MySQL.
3. **Role normalization before the MySQL collation change**, both in R-12. Done in that order: role lookup on MySQL used to work only because matching was loose.

## Milestone 0: Safety net

### R-01: Test harness and store contract suite

**Severity:** High · **Complexity:** M · **Depends on:** nothing

One set of store checks, generic over the backend, called from each backend's test file. Replaces the skip-as-pass behaviour.

- [x] Every check runs as its own named test per backend.
- [x] Update, delete and lookup tests use at least two rows and confirm the other row is unchanged.
- [x] PostgreSQL and MySQL use separate variables. With `REQUIRE_DB_TESTS=1`, a missing URL fails the run.
- [x] Each server test uses its own database and removes it afterwards.

### R-02: Tests for the managers

**Severity:** High · **Complexity:** M · **Depends on:** R-01

- [x] Sign-in is tested for right, wrong, unknown user, no password, unconfirmed and locked, with exact results.
- [x] Change, set, add and remove password read the row back from the database.
- [x] Every `IdentityError` variant has a test for its HTTP status and body, and none exposes store or hash detail.
- [x] Tests for known defects are written with the fix, not ignored or weakened to pass.

### R-03: CI on real databases

**Severity:** High · **Complexity:** M · **Depends on:** R-01

- [x] CI runs the contract suite on SQLite, PostgreSQL and MySQL.
- [x] Clippy and tests run for each backend alone, and for SQLite without `bcrypt` and without `web`.
- [x] The MSRV job's log shows Rust 1.94, overriding `rust-toolchain.toml`.
- [x] The obsolete `RUSTSEC-2026-0459` exception is removed and yanked `serde` versions are updated.

## Milestone 1: Safe core

### R-04: Reliable migrations

**Severity:** High · **Complexity:** M · **Depends on:** R-03 · **Closes:** DB-11, DB-12, DB-14, DB-15

- [x] After a failed migration, a second instance gets an answer within 5 seconds on every backend, and succeeds once the cause is removed.
- [x] Each new MySQL migration file holds one statement, and the repair procedure is documented.
- [x] Eight simultaneous `migrate()` calls all succeed, in 20 repeated runs on SQLite.
- [x] `export_migrations` writes every migration, not one named file, and its use alongside `migrate()` is documented.

### R-05: One representation for `lockout_end`

**Severity:** Critical · **Complexity:** M · **Depends on:** R-04, D1 · **Closes:** DB-1, DB-2, part of SEC-6

- [x] Creating, reading, updating and deleting a user works on all three backends with `lockout_end` both empty and set.
- [x] `set_lockout_end` cannot be given an unparseable value.
- [x] A database created by the current migration upgrades with existing lockout values intact.

### R-06: Writes that cannot undo each other

**Severity:** Critical · **Complexity:** L · **Depends on:** R-02, R-05 · **Closes:** SEC-5, SEC-11, IMP-1 (users)

Sign-in updates only its own columns. The failure count is changed in one SQL statement. Other updates check `concurrency_stamp`. This adds methods to the store trait. On MySQL, assign `lockout_end` before the count, because assignments run left to right.

- [x] In 100 rounds of password change against parallel sign-ins, with right and wrong old passwords, the old password never works afterwards.
- [x] 200 parallel wrong guesses leave the account locked, and a correct password in the same burst fails once the limit is reached.
- [x] A stale update returns `ConcurrencyFailure` and changes nothing.
- [x] Updating a deleted user returns `UserNotFound`.
- [x] All of the above pass on every backend.

### R-07: Lockout rules

**Severity:** Critical · **Complexity:** S · **Depends on:** R-06 · **Closes:** SEC-1, SEC-6, SEC-14

- [x] A user created with default options locks on the fifth failure. An option can turn this off for new users.
- [x] After a lockout expires, the user has the full number of attempts again.
- [x] An explicit lockout applies whatever the user's flag says, and resetting the count does not remove it.
- [x] With two-factor on, a correct password alone does not reset the count.

### R-08: Security boundaries and credential lifecycle

**Severity:** Critical · **Complexity:** L · **Depends on:** nothing · **Closes:** SEC-2, SEC-4, SEC-13, SEC-15, SEC-16

Planned as a small item that would switch password reset off until R-20. Extended to replace it, and to add sessions and Axum guards, because SEC-16 has no honest fix without them.

- [x] `reset_password` does not accept the security stamp. Tokens are random, hashed at rest, expire, and work once, also in parallel, on every backend.
- [x] A token fails for another user or purpose, and after a password, email, two-factor or stamp change, or an administrator's lockout, even once lifted.
- [x] `Debug` output and logs contain no hash, stamp or token value, and `UserAccount` and `UserToken` cannot be serialized.
- [x] A request body cannot set the ID, confirmation flags, stamps or failure count.
- [x] Email addresses with whitespace or control characters are rejected.
- [x] No example accepts a user name or ID as proof of identity, and all README Rust code compiles in CI.
- [x] Sessions end on expiry, sign-out, a password change and an administrator's lockout.
- [x] Protected routes answer 401 signed out, 403 without the role or claim, and 500 if the database fails.
- [x] A user with two-factor on gets no session from a password alone. This replaces "two-factor cannot be enabled", which would have broken hosts that check the second factor themselves (IMP-7).

### R-09: Manager rules applied consistently (main part done)

**Severity:** High · **Complexity:** M · **Depends on:** R-06, D2 · **Closes:** IMP-2, IMP-3, IMP-4, SEC-8, SEC-12, part of SEC-7

- [x] `update` applies the same validation and confirmation rules as the setters. Removing an email frees the address.
- [x] After any failed method, the caller's `UserAccount` equals its earlier value.
- [x] Changing the name or phone rotates the security stamp, as email and two-factor do.
- [x] Confirming a missing email or phone returns an error.
- [x] The managers use `PasswordValidator`, and a custom one takes effect. Every `PasswordOptions` field changes behaviour.
- [ ] The same for `LookupNormalizer`.
- [x] Password length counts characters and has a maximum.
- [x] User names have a maximum length.
- [x] Looking up `mıke@x.com` does not return `mike@x.com`. Existing normalized values have an upgrade path.

### R-10: Sign-in hardening (done)

**Severity:** High · **Complexity:** M · **Depends on:** R-02 · **Closes:** SEC-3, SEC-9, SEC-10, SEC-18 and IMP-5

Hashing runs on blocking threads with a limit. The synchronous `check_password`, `hash_password` and `verify_password` are gone.

- [x] Every refused sign-in runs exactly one password hash, including unknown users and users with no password (checked with a counting hasher).
- [x] `NotAllowed` is returned only after a correct password, and never during a lockout.
- [x] A lockout is not visible in the result.
- [x] No manager method hashes on an async thread or holds a connection meanwhile, and dropped requests count towards the limit.
- [x] During 256 simultaneous sign-ins, a 1 ms timer is delayed by no more than 50 ms on 4 workers. Measured: 14 to 21 ms, before the change 134 to 194 ms. On an overloaded machine it was up to 60 ms, before 436 ms.
- [x] A weak legacy hash is upgraded even if its password fails the current policy.
- [x] A damaged hash is an error in `verify_password_async`. In a sign-in it looks like a wrong password, with `SignInFailure::DamagedHash` for the logs.
- [x] Argon2 and bcrypt settings outside safe limits are rejected (SEC-18).
- [x] A hash is replaced only if a new one is stronger, with either hasher (SEC-10).
- [x] A hash in a format the hasher does not support is an error in `verify_password_async` too (IMP-5).

### R-11: Ownership checks on removal (done)

**Severity:** Low · **Complexity:** S · **Depends on:** R-01 · **Closes:** SEC-17

- [x] Removing a claim or login requires the user ID, and does nothing when it belongs to someone else.

## Milestone 2: Consistent storage

### R-12: Schema corrections (done)

**Severity:** High · **Complexity:** M · **Depends on:** R-04 · **Closes:** DB-5, DB-9, DB-10, DB-13

- [x] "Admin" and "ADMIN" cannot both exist, and either finds the role, on every backend.
- [x] Login keys `aBc` and `ABC` can belong to different users, and `JOSE` does not find `JOSÉ`.
- [x] Upsert on `normalized_name` works on every backend.
- [x] Databases with existing data upgrade, with a clear error if duplicates block it.

### R-13: Composite keys and a smaller `Repository`

**Severity:** High · **Complexity:** M · **Depends on:** R-01 · **Closes:** DB-3 and DB-4 (done), API-7

Composite keys are done. What is left is API-7: bulk operations and paging are still required methods.

- [x] The by-ID methods of the user-role, login and token stores work, and need the whole composite key: a user ID alone does not compile. This replaces "do not exist", because deleting or checking one row by its key is useful.
- [x] Paging those stores works on every backend.
- [x] A second `set_token` for the same key replaces the value.
- [ ] A custom user store needs no more than six methods, plus those R-06 adds.

### R-14: Safe upserts and limits (done)

**Severity:** High · **Complexity:** M · **Depends on:** R-12, R-13 · **Closes:** DB-6 (done), DB-16

- [x] An upsert never changes a row other than the one matched by the named columns, on every backend.
- [x] Values that are too long are rejected with the same error everywhere.
- [x] Repeated keys in one batch give the same result on every backend.
- [x] A batch larger than MySQL's largest packet succeeds: tried with 72 MB and a limit of 64 MB.

### R-15: Resolve `Uuid` support (done)

**Severity:** Medium · **Complexity:** S to remove, M to support · **Depends on:** R-01, D3 · **Closes:** DB-7

- [x] Either `Uuid` passes the whole contract suite on every backend, or it does not compile as an ID.

## Milestone 3: Stable API

These break callers, so they belong before the first published release.

### R-16: One clear manager

**Severity:** High · **Complexity:** L · **Depends on:** R-06, D4, D5 · **Closes:** API-2, API-3

- [ ] No public manager can create a user without validation and normalization.
- [ ] Register and sign-in need no trait imports (if D4 is accepted).
- [ ] The chosen design lets one service read a user's roles and claims.
- [x] `examples/basic.rs` registers a user and signs in.

### R-17: A builder that builds

**Severity:** High · **Complexity:** M · **Depends on:** R-16 · **Closes:** API-4, API-9

- [ ] Getting from a pool to a working manager is one expression with no type annotations.
- [ ] Options given to the builder change behaviour. `auto_migrate` works or is gone.
- [ ] An unsupported ID type fails to compile where it is chosen.

### R-18: Errors callers can act on

**Severity:** High · **Complexity:** M · **Depends on:** R-16 · **Closes:** API-1, API-5, DB-8 (done)

- [x] Of two simultaneous registrations with one name, exactly one succeeds and the other gets `DuplicateUserName` (409).
- [ ] A weak password returns 400 with a stable code for each failed rule.
- [x] Error enums are `#[non_exhaustive]`.
- [ ] Store errors keep their source.
- [ ] Adding a password when one exists has its own error.

### R-19: Deliberate public surface

**Severity:** Medium · **Complexity:** M · **Depends on:** R-13, R-16 to R-18 · **Closes:** API-6, API-8, API-10, API-12

- [ ] Internal modules are private, and custom stores, IDs and hashers can be written using documented exports only.
- [ ] `use axum_identity::*` does not shadow `core`.
- [ ] Adding an entity field or option does not break callers.
- [ ] No public option, type or dependency is unused.

## Milestone 4: Usable 0.1

### R-20: Confirmation tokens (main part done)

**Severity:** High (missing) · **Complexity:** M · **Depends on:** R-09 · **Closes:** rest of SEC-7

Uses the tokens of R-08, with new purposes.

- [x] Password reset requires a token.
- [x] Email and phone confirmation require a token, which fails for any other address.
- [x] Changing an address can wait until the new one is confirmed: `confirm_email_change`.
- [ ] Short phone codes, with a limit for wrong ones.

### R-21: Roles by name

**Severity:** High (missing) · **Complexity:** M · **Depends on:** R-12, R-16

- [ ] Users can be added to, removed from and checked against roles by name, in any case.
- [ ] `role_exists` works, and a user's roles are returned as names.

### R-22: Complete claim operations

**Severity:** Medium (missing) · **Complexity:** S · **Depends on:** R-16

- [ ] Claims can be added in batches, replaced and removed by type and value, and users can be found by claim.
- [ ] A failed batch changes nothing.

### R-23: Claims principal (done in R-08)

**Severity:** High (missing) · **Complexity:** S · **Depends on:** R-21, R-22

- [x] The principal holds the ID, name, email, roles and claims, and never the password hash.

### R-24: Cookie sessions (done in M2)

**Severity:** Critical (missing) · **Complexity:** L · **Depends on:** R-07, R-10, R-17, R-23

- [x] Sign-in sets an `HttpOnly`, `Secure`, `SameSite` cookie, and state-changing requests are protected against CSRF.
- [x] Sign-out makes a session unusable, and a changed or expired token gives 401.
- [x] Changing the password ends all sessions at once.
- [x] A session can end after a time without use.
- [x] A user can stay signed in: `SessionStart::persistent`. `TSignInManager::sign_in` starts no session, so its `is_persistent` still has no effect.
- [x] `RequiresTwoFactor` never creates a session.
- [x] An extractor gives handlers the current user.

### R-25: Role and claim guards (done in R-08)

**Severity:** High (missing) · **Complexity:** S · **Depends on:** R-24

- [x] A guarded route returns 401 when signed out, 403 without the role or claim, and 200 with it.

### R-26: Refresh tokens (deferred if D6 is accepted)

**Severity:** Medium (missing) · **Complexity:** M · **Depends on:** R-20, R-23

- [ ] Expired tokens are rejected, and refresh fails after a security stamp change.

### R-27: Documentation and release

**Severity:** High · **Complexity:** M · **Depends on:** all 0.1 items · **Closes:** API-11

- [x] All README Rust code compiles in CI, and rustdoc builds without warnings.
- [x] Both licence files exist. The package contains no databases, editor or tool output.
- [ ] The `release-readiness` skill returns GO.

## After 0.1

| Item | Complexity | Depends on | Main acceptance test |
| --- | --- | --- | --- |
| ~~TOTP, recovery codes, and a token for the state between password and code~~ (done as [W-12](mfa-design.md); no remembered device) | L | R-13, R-24 | RFC 6238 examples pass; no code works twice; wrong codes have limits of their own |
| External login (OAuth/OIDC) | L | R-12, R-24, creating users without a password | Bad state is rejected; accounts are never linked by email alone |
| Role claims | M | R-23 | A role's claims appear in the principal on every backend |
| Phone number change by code | M | R-20 | A code works once, for one number |
| Personal data export | S | R-21 | Includes profile, logins and claims; excludes secrets |
| Ready-made endpoints | L | R-20, R-24 | Reset gives the same response for known and unknown emails |
| Passkeys | XL | R-24 | A replayed challenge is rejected |

## Exit checks

| Milestone | Done when |
| --- | --- |
| 0 | CI runs real tests on all three databases, and a missing database fails the run |
| 1 | No open Critical or High SEC-*, DB-1, DB-2, DB-11 or DB-12. All 22 deliberate bugs from the audit are caught |
| 2 | The compatibility matrix has no ❌ for a supported feature |
| 3 | The register and sign-in app compiles with root imports only, and no further breaking change is planned |
| 4 | R-27 is complete |

## How the findings were checked

Six agents audited separately. The serious new findings were then reproduced with a second, separate test program: SEC-5, SEC-11 to SEC-15, IMP-1, IMP-2, IMP-4, DB-6 and DB-10 to DB-14. DB-1 to DB-5 and SEC-1 to SEC-3 had been reproduced earlier.

Resting on one agent's run: SEC-9, SEC-10, SEC-18, IMP-3, IMP-5, DB-15, DB-16 and the mutation results. Findings marked "by reading" were not run.

Not covered: MariaDB, older database versions, and ASP.NET Core Identity's own documentation, which was compared from memory.
