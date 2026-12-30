# Production readiness audit

What the crate can and cannot do today, checked at commit `abac764` on 25 December 2026. **Verdict: not ready for production.** The password, session and storage core holds up. Two-factor sign-in, browser sessions, rate limiting and external sign-in are missing, and nine findings are open.

**Milestone M1 has changed this picture since.** It closes SEC-12 and SEC-17, and adds session details, an idle limit and a limited hashing queue. **M2** adds cookie sessions with CSRF protection, a list of sessions and an in-memory rate limiter. The rest of this page still describes `abac764`. **It is history: the current state is in the [release readiness audit](release-readiness-audit.md).**

The plan is in [production-readiness-roadmap.md](production-readiness-roadmap.md).

## How to read this

| Word | Meaning |
| --- | --- |
| **Verified** | The code does it, and a test asserts it |
| **Partial** | Some of it exists. The gap is named |
| **Planned** | Not in the code. Described only in the design documents |

**Numbers.** W-12 to W-15 in these documents are the four new workstreams, first requested as R-12 to R-15. They were renamed because the [implementation roadmap](implementation-roadmap.md) already uses those numbers: its R-12 is "Schema corrections". Items from that file are written with its name, such as *R-24 (Cookie sessions)*.

## Evidence

| Check | Result |
| --- | --- |
| `cargo test --offline` during this audit | SQLite 166, unit 25, statement count 1, documentation 14 and 4: all passed. No PostgreSQL or MySQL test ran in this command |
| `make verify` with both servers, before the commit, on the same code | SQLite 166, PostgreSQL 158, MySQL 158 passed |
| GitHub Actions on `abac764`, run 51763324137 | Every job passed, including the database job (PostgreSQL 17, MySQL 8.4) |
| `cargo audit --no-fetch` | Passed, with no exceptions in `.cargo/audit.toml` |
| Independent re-check of each claimed fix | Source and test read for each. The open findings marked ▸ were also reproduced with a small program |

## Claimed fixes

All are present. None was contradicted.

| Finding | Status | A test that covers it |
| --- | --- | --- |
| SEC-2 Reset token | Verified | `a_token_resets_the_password_once` |
| SEC-3 User enumeration | Verified, with [known leftovers](security-model.md) | `every_refusal_looks_the_same_and_costs_one_hash` |
| SEC-4 Secrets in output | Verified | `secrets_do_not_reach_debug_output_or_logs` |
| SEC-5 Undone password change | Verified | `an_old_password_is_refused_if_it_changes_during_sign_in` |
| SEC-9 Hashing on async threads | Verified, with leftovers below | `no_operation_hashes_on_the_async_thread_or_holds_a_connection` |
| SEC-11 Parallel guesses | Verified | `parallel_guesses_reach_the_limit` |
| SEC-13 Deserialized users | Verified | `compile_fail` example on `UserAccount` |
| SEC-14 Administrator lockout | Verified | `failures_and_resets_leave_an_administrator_lockout_alone` |
| SEC-15 Email validation | Verified. The test covers line breaks, not a plain space | `saving_new_credentials_with_update_ends_sessions_and_resets` |
| SEC-16 README example | Verified | `the_axum_example_works_and_refuses_what_it_should` |
| DB-3 Composite keys | Verified | `logins_support_every_generic_operation` |
| DB-4 `set_token` | Verified | `setting_a_token_replaces_only_that_token` |
| DB-5 Role names | Verified | `role_names_are_unique_and_found_whatever_their_case` |
| DB-6 Upsert hits another row | Verified. The defect only ever showed on MySQL, where CI runs the test | `an_upsert_never_overwrites_a_row_found_through_another_key` |
| DB-8 Duplicate as store error | Verified | `simultaneous_registrations_of_one_name_create_one_user` |
| DB-9 Missing indexes | Present in the migrations. **No test** | None |
| DB-10 Inexact matching on MySQL | Verified, as for DB-6 | `external_identities_match_exactly` |

DB-7 falls in the range "DB-3 to DB-10", but was not fixed then: `Uuid` IDs worked only on SQLite. **Fixed since.**

## Open findings

| Finding | Severity | Blocks |
| --- | --- | --- |
| SEC-7 ▸ **Fixed since.** `confirm_email` and `confirm_phone_number` need no proof | Medium | W-15, release |
| SEC-8 ▸ **Fixed since.** Unique characters ignored, bytes counted, no maximum length | Medium | Release |
| SEC-12 ▸ `mıke@x.com` finds `mike@x.com` | Medium | W-15, release |
| SEC-17 Claims and logins removed without an owner check | Low for the crate, serious in a careless host | W-15 |
| SEC-10 ▸ **Fixed since.** bcrypt as main hasher writes a new hash at every sign-in | Low | - |
| SEC-18 ▸ **Fixed since.** Weak Argon2 settings accepted | Low | Release |
| SEC-9 leftovers: synchronous methods still block, but are deprecated. The hashing queue now has a maximum | Medium under load | W-14 |
| SEC-3 leftovers: old hash formats take a different time, registration reveals taken names | Low | - |
| DB-7 `Uuid` IDs, DB-16 limits differ, DB-17 inexact IDs on MySQL. **All fixed since** | Medium, medium, low | Release |

## The four workstreams today

### W-12 Two-factor

**Implemented since**, see [mfa-design.md](mfa-design.md). This was the state before:

| Part | Status | Where |
| --- | --- | --- |
| Password alone gives no session while the flag is on | Verified | `SignInManager::create_session` |
| Changing the flag ends all sessions | Verified | `IdentityManager::update` |
| Second step | Partial: the host has to build it, then call `create_session_after_two_factor` | |
| TOTP, secret storage, challenge, recovery codes, resets | Planned | Nothing in the code |

`two_factor_enabled` is a flag, not two-factor authentication. Four properties are unsafe to build on:

1. ▸ **`create_session_after_two_factor` takes any current user and no proof.** It worked for a user found by name alone.
2. ▸ `set_two_factor_enabled` turns the flag on or off with no secret and no code.
3. ▸ **Lockout does not protect codes well enough.** It never applies to a user with `lockout_enabled = false`: 50 failures, no lock. For the others it allows about 1,440 guesses a day, which is a 79% chance to hit a code within a year ([calculation](mfa-design.md#why-lockout-is-not-enough)).
4. `user_tokens` stores values as given and overwrites without a condition, so it can neither protect a secret nor stop a code from being used twice.

### W-13 Sessions

| Part | Status |
| --- | --- |
| Random token, stored as a hash, tied to the security stamp | Verified |
| Absolute expiry (8 hours), sign-out here or everywhere | Verified |
| Ends on a password, email, two-factor or stamp change, an administrator's lockout, deletion | Verified |
| Axum middleware, extractor and policies, for `Authorization: Bearer` | Verified |
| Changing the phone number or user name keeps sessions | Verified, and deliberate |
| Cookies, CSRF protection, idle expiry, rotation, list of sessions | Planned |
| `is_persistent` | Accepted by `sign_in`, then ignored |

The session row holds no last use, sign-in method or sign-in time, and `SessionAuthenticator` returns only the `Principal`. That is the gap to close first.

### W-14 Rate limiting

| Part | Status |
| --- | --- |
| Account lockout | Verified. It is a different thing: it protects one account, not the service |
| Limit on simultaneous hashes | Verified. The queue behind it has no maximum |
| Limits by account, IP address or action | Planned |

`change_password` does not count wrong passwords, and `generate_password_reset_token` adds a row on every call.

### W-15 External sign-in

| Part | Status |
| --- | --- |
| `UserLogin` table and manager, exact matching, one owner per identity | Verified |
| Creating a user without a password | Missing. Going around the manager leaves no normalized name and no stamp, so no session either ▸ |
| Unlinking | Unsafe: no owner check, and it can remove the last way to sign in ▸ |
| OAuth2, OIDC, state, nonce, PKCE, ID tokens | Planned |

`login_provider` holds 128 characters on MySQL, and an issuer URL can be longer.

## Other obstacles

| Obstacle | Effect |
| --- | --- |
| `IdentityError` and `SignInResult` are not `#[non_exhaustive]` | Each new variant breaks callers. Fix once, before adding any |
| `SecurityTokenStore` is public | A new required method breaks custom stores. New abilities go in new traits, and sign-in has to require them |
| Each manager has its own store, with no shared transaction | Two-factor and external sign-up change several tables at once. That needs single store methods |
| Fields of `UserAccount` are public and `update` saves them | Code could switch `two_factor_enabled` off without the two-factor manager. **Fixed since:** `create` and `update` refuse it |
| Licence files named in `Cargo.toml` and README do not exist | Blocks publishing |

## Not covered

No load test, penetration test, or review by someone outside this project was done. MariaDB, Windows, and other versions of MySQL were not tested.
