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
| Email validation | Limited | Checks length, a single inner `@`, and no spaces, control characters or `"(),:;<>[\]`. Only a confirmation shows that an address exists |
| Phone number validation | Limited | At most 256 characters, no line breaks or control characters. No format |
| Unique email | Supported | Always: a unique index. It cannot be turned off |
| Password policy | Supported | The same everywhere. No list of common passwords and no history: add a `PasswordValidator` |
| Argon2id hashing | Supported | 19 MiB, 2 iterations, parallelism 1. On blocking threads, with a limit |
| bcrypt verify and upgrade | Supported | Feature `bcrypt`. Upgraded at the next successful sign-in, except for passwords over 72 bytes or with a zero byte. A cost over 16 is refused |
| Add, change, remove password | Supported | `add_password` returns `ConcurrencyFailure` if one exists |
| Reset password | Supported | Hashed, single-use, expiring token |
| Optimistic concurrency | Limited | Users through `IdentityManager` only; not roles, and not `UserAccountManager` or a store |
| Custom password validator | Supported | `with_password_validator`, as many as you add. `validate_for` sees the user name and email address |
| Check of the options | Limited | Unknown keys and values that switch a protection off are errors with serde. `IdentityOptions::validate` has to be called for options set in code, and for groups read alone |
| Custom name normalizer | Planned | The rules are fixed |
| Custom ID type | Limited | Has to be stored as text of at most 36 characters. `Uuid` itself is refused by the compiler (DB-7) |
| Custom user type or fields | Planned | Keep them in a table of your own, with the user's ID |
| Personal data export | Planned | |

## Confirmation and tokens

| Feature | Status | Notes |
| --- | --- | --- |
| Confirming the current email address or phone number | Supported | By a token that works once, for one address |
| Changing an email address inside a session | Supported | `generate_email_change_token`, then `confirm_email_change`: the old address stays until the new one is proved. Needs a fresh proof. Ends with the session that asked; another device can confirm |
| Changing it at once | Limited | `change_email` and `set_email`. The new address is unconfirmed. `change_email` refuses if `require_confirmed_email` is on |
| Changing a phone number | Limited | At once and unconfirmed, without a variant that keeps the session |
| Short phone codes | Planned | |
| Custom token purposes | Planned | |
| Stored user tokens | Limited | Stored readable, as given, without expiry |

## Sign-in

| Feature | Status | Notes |
| --- | --- | --- |
| Password sign-in | Supported | Unknown users, wrong passwords and locked accounts look alike |
| Lockout after failures | Supported | On for new and imported users. [Existing users](upgrading.md#steps) need one statement |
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
| Role create, update, delete, find by ID | Limited | Names are unique whatever their case. No validation, and a duplicate or a missing role is a store error |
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
| Role, claim and custom policies | Supported | `Policy` and `authorize`. `Policy::recently_authenticated` asks for a fresh proof |
| Ready-made endpoints | Planned | `examples/axum_auth.rs` and `examples/browser_app.rs` show them |
| Service registration by builder | Planned | `IdentityBuilder` migrates and exports SQL. It builds no manager |

## Data access

| Feature | Status | Notes |
| --- | --- | --- |
| Bulk create, upsert, update, delete | Supported | [Two differences](database-design.md#db-16-limits-differed-between-backends-fixed-was-medium) between the databases remain |
| Paging | Supported | |
| Embedded migrations | Supported | A failure on MySQL needs manual repair (DB-12). There are no down migrations |
| Migrating when the application starts | Planned | Call `migrate` |
| Custom user store | Limited | 17 required methods, and more traits for tokens, sessions and two-factor. Only the SQL stores are tested |

## Public items without an effect

The others are [gone](upgrading.md#code-that-no-longer-compiles).

| Item | What happens |
| --- | --- |
| `Role::concurrency_stamp` | Stored, never compared |

## Implementation defects

Methods that exist but do not do what they promise. Security and database defects have their own documents.

| ID | Severity | Defect | Evidence |
| --- | --- | --- | --- |
| IMP-1 | Fixed, was medium | Updating a role that no longer exists returned `Ok`, and so did `Repository::update` for every entity. It is `sqlx::Error::RowNotFound` now | `roles::updating_a_role_that_is_gone_fails_and_brings_nothing_back`, `integrity::*_support_every_generic_operation` |
| IMP-2 | Fixed | `IdentityManager::update` reported a duplicate name or email as a store error | `integrity::a_conflicting_change_reports_the_duplicate_and_keeps_both_users` |
| IMP-3 | Fixed, was high | A failed write left the caller's `UserAccount` changed, so the next save could store a password that had been refused | `accounts::a_change_that_fails_leaves_the_callers_copy_alone` |
| IMP-4 | Fixed | `confirm_email` and `confirm_phone_number` succeeded when there was no email or phone | `tests/contract/confirmation.rs` |
| IMP-5 | Fixed, was medium | An unsupported stored hash was reported as a wrong password, and so was any bcrypt hash without the feature `bcrypt`. It is an error now, and `DamagedHash` in the diagnosis of a sign-in. Strangers still see no difference | `hardening::an_unsupported_hash_is_hidden_from_strangers_and_an_error_for_the_host` |
| IMP-7 | Fixed | `set_two_factor_enabled` worked although the crate had no second step. The method is gone | `accounts::an_administrator_can_turn_two_factor_off` |
