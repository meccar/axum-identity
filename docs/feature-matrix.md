# Feature matrix

Compared with ASP.NET Core Identity, from memory and not against its documentation. Checked against the code on 26 December 2026.

Every feature has one of three statuses. The README and the other documents use the same words:

| Status | Meaning |
| --- | --- |
| **Supported** | Implemented and supported: it does what is described, and a test asserts it |
| **Limited** | Implemented with limitations: it works, but the note names what is missing or surprising |
| **Planned** | Not implemented. *Not planned* marks what is left out on purpose |

Unless the note says otherwise, tests run on SQLite, PostgreSQL and MySQL. IDs such as SEC-1 and DB-1 refer to [security-model.md](security-model.md) and [database-design.md](database-design.md).

## Users and passwords

| Feature | Status | Notes |
| --- | --- | --- |
| Create, find, update, delete user | Supported | Creating a user requires a password. A refused or failed change leaves the caller's copy as it was |
| Change user name | Limited | Accepts no name at all |
| User name validation | Supported | List of allowed characters, at most 256 of them |
| Email validation | Limited | Checks length, a single inner `@`, and no spaces or control characters. Only a confirmation shows that an address exists |
| Unique email | Limited | `require_unique_email = false` only skips the first check: the unique index still applies |
| Password policy | Supported | The same everywhere. No list of common passwords and no history: add a `PasswordValidator` |
| Argon2id hashing | Supported | 19 MiB, 2 iterations, parallelism 1. On blocking threads, with a limit |
| bcrypt verify and upgrade | Supported | Feature `bcrypt`. Upgraded at the next successful sign-in, except for passwords over 72 bytes or with a zero byte |
| Add, change, remove password | Supported | `add_password` returns `ConcurrencyFailure` if one exists |
| Reset password | Supported | Hashed, single-use, expiring token |
| Optimistic concurrency | Limited | Users through `IdentityManager` only; not roles, and not `UserAccountManager` or a store |
| Custom password validator | Supported | `with_password_validator` |
| Custom name normalizer | Planned | The trait `LookupNormalizer` exists, but no manager takes one |
| Custom ID type | Limited | Has to be stored as text of at most 36 characters. `Uuid` itself is refused by the compiler (DB-7) |
| Custom user type or fields | Planned | Keep them in a table of your own, with the user's ID |
| Personal data export | Planned | |

## Confirmation and tokens

| Feature | Status | Notes |
| --- | --- | --- |
| Confirming the current email address or phone number | Supported | By a token that works once, for one address |
| Changing an email address | Limited | **The new address replaces the old one at once**, and is unconfirmed. `change_email` needs a fresh proof |
| Changing a phone number | Limited | The same, without a variant that keeps the session |
| Change only after the new address is confirmed, short phone codes | Planned | |
| Custom token purposes | Planned | |
| Stored user tokens | Limited | Stored readable, as given, without expiry |

## Sign-in

| Feature | Status | Notes |
| --- | --- | --- |
| Password sign-in | Supported | Unknown users, wrong passwords and locked accounts look alike |
| Lockout after failures | Supported | On for new users. [Existing users](upgrading.md#steps) need one statement |
| Lockout by an administrator | Supported | `set_lockout_end`; independent of the failure count |
| Require confirmed email or phone | Supported | |
| Two-factor with an authenticator app (TOTP) | Limited | Feature `mfa`. **Not tried with a real app.** No QR code: the host draws it from the link |
| Recovery codes | Supported | Ten, each works once |
| Reset of two-factor by an administrator | Supported | `disable_two_factor_without_proof` |
| Codes by mail or SMS, custom second factors, remembered device | Not planned | |
| Passkeys | Planned | |
| External logins | Limited | Records only: link, unlink, list, find |
| External sign-in (OAuth 2, OpenID Connect) | Planned | [Design](oauth-oidc-design.md) only. Being an OAuth server is not planned |
| Sessions as bearer tokens | Supported | Absolute limit, and an idle limit that is off by default |
| Persistent sign-in | Supported | `SessionStart::persistent`: 14 days by default. The parameter of `sign_in` has no effect |
| Asking for the password again | Supported | `confirm_password`, and with a second factor `confirm_identity`, limited to five wrong ones |
| Cookie authentication | Supported | With a check of the origin, and a CSRF token if you want one. Tried in one Chromium browser |
| Rate limits by address and account | Limited | In memory, for each instance. The host has to call them |
| Rate limits shared by several instances | Planned | Implement `RateLimiter` yourself until then |
| Security stamp validation | Supported | On every use of a session |
| Sign-out, here or everywhere | Supported | Everywhere also ends a sign-in that waits for its second factor |
| List of active sessions, ending one of them | Supported | |
| Refresh tokens | Planned | Sessions can be revoked and renewed already |

## Roles and claims

| Feature | Status | Notes |
| --- | --- | --- |
| Role create, update, delete, find by ID | Limited | Names are unique whatever their case. No validation, a duplicate is a store error, and updating a deleted role returns `Ok` (IMP-1) |
| Find role by name | Supported | Whatever its case |
| Role membership | Limited | By role **ID**: add, remove, list. A list holds pairs of IDs, without pages. Adding twice is a store error |
| `is_in_role`, membership by role name, batches | Planned | Inside a session, `Principal::has_role` does the check |
| User claims: add, list, remove | Limited | Removed by claim ID. Duplicates and empty values are accepted |
| Replace claim, remove by type and value, users for a claim | Planned | |
| Role claims | Planned | No entity or table |
| Claims principal | Supported | `Principal`: ID, name, email, roles, claims. Role names match whatever their case, claims exactly |

## Axum integration

Tested on all three databases, with requests through the router.

| Feature | Status | Notes |
| --- | --- | --- |
| `IdentityError` as HTTP response | Supported | Generic messages |
| Session middleware, `AuthenticatedUser`, `SessionToken`, `BearerToken` | Supported | |
| Check of the origin, CSRF token | Supported | Part of `authenticate_with` |
| Client address, limit by address, 429 | Supported | `web::limit`. Behind a proxy, list it in `TrustedProxies`. Not tried with a real proxy |
| Role, claim and custom policies | Supported | `Policy` and `authorize` |
| Ready-made endpoints | Planned | `examples/axum_auth.rs` and `examples/browser_app.rs` show them |
| Service registration by builder | Planned | `IdentityBuilder` migrates and exports SQL. It builds no manager |

## Data access

| Feature | Status | Notes |
| --- | --- | --- |
| Bulk create, upsert, update, delete | Supported | [Two differences](database-design.md#db-16-limits-differed-between-backends-fixed-was-medium) between the databases remain |
| Paging | Supported | |
| Embedded migrations | Supported | A failure on MySQL needs manual repair (DB-12). There are no down migrations |
| Migrating when the application starts | Planned | `auto_migrate` has no effect: call `migrate` |
| Custom user store | Limited | 17 required methods, and more traits for tokens, sessions and two-factor. Only the SQL stores are tested |

## Public items without an effect

They compile and do nothing. Removing or connecting them changes the public API, which is decided with R-17 and R-19 of the [roadmap](implementation-roadmap.md).

| Item | What happens |
| --- | --- |
| `IdentityOptions::auto_migrate` | Never read |
| `IdentityConfig`, `DatabaseProvider`, `IdentityIdType` | Never read. `Int64` and `Uuid` name types that are no `IdentityId` |
| `is_persistent` of `TSignInManager::sign_in` | Ignored |
| `IdentityBuilder::{with_options, options, with_key}` | Stored only |
| `LookupNormalizer`, `UpperInvariantLookupNormalizer` | No manager takes one |
| `Dialect::placeholder`, `Dialect::SUPPORTS_RETURNING` | Never used |
| `IdentityResult`, `IdentityErrorDescription` | Never produced |
| `generate_random_bytes` | Never called |
| `Role::concurrency_stamp` | Stored, never compared |

## Implementation defects

Methods that exist but do not do what they promise. Security and database defects have their own documents.

| ID | Severity | Defect | Evidence |
| --- | --- | --- | --- |
| IMP-1 | Medium, open | Updating a role that no longer exists returns `Ok`. Fixed for users | `BaseStore::update` ignores the number of rows |
| IMP-2 | Fixed | `IdentityManager::update` reported a duplicate name or email as a store error | `integrity::a_conflicting_change_reports_the_duplicate_and_keeps_both_users` |
| IMP-3 | Fixed, was high | A failed write left the caller's `UserAccount` changed, so the next save could store a password that had been refused | `accounts::a_change_that_fails_leaves_the_callers_copy_alone` |
| IMP-4 | Fixed | `confirm_email` and `confirm_phone_number` succeeded when there was no email or phone | `tests/contract/confirmation.rs` |
| IMP-5 | Medium, open | An unsupported stored hash is reported as a wrong password, not an error. So is any bcrypt hash when the `bcrypt` feature is off. Nobody gets in, but the cause is hard to find | `refuse_unknown_format` in `argon2_password_hasher.rs` |
| IMP-7 | Fixed | `set_two_factor_enabled` worked although the crate had no second step. The method is gone | `accounts::an_administrator_can_turn_two_factor_off` |
