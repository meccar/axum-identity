# Feature matrix

Compared with ASP.NET Core Identity. Audited at commit `6e110b8` and updated with each change since.

**Status:** ✅ implemented · ⚠️ present with a defect or gap · ❌ missing

**Tested** means the repository has an automated test for it. IDs such as SEC-1 and DB-1 refer to [security-model.md](security-model.md) and [database-design.md](database-design.md).

Tests marked Yes run on SQLite, PostgreSQL and MySQL. For differences between backends, see the compatibility matrix.

## Users and passwords

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| Create, find, delete user | ✅ | Yes | Creating a user requires a password |
| Update user | ⚠️ | Yes | IMP-2 |
| Change user name | ⚠️ | Yes | Accepts no name at all |
| User name validation | ⚠️ | Yes | Allowed-character list; no length limit |
| Email validation | ⚠️ | Yes | Checks length, a single inner `@`, and no spaces or control characters |
| Unique email | ⚠️ | Default setting | `require_unique_email = false` only skips the first check: the unique index still applies |
| Password policy | ✅ | Yes | The same everywhere. No list of common passwords and no history |
| Argon2id hashing | ✅ | Yes | 19 MiB, 2 iterations, parallelism 1. On blocking threads, with a limit |
| bcrypt verify and upgrade | ✅ | Yes | Upgraded at the next successful sign-in |
| Add, change, remove password | ✅ | Yes, also in parallel | `add_password` returns `ConcurrencyFailure` if one exists |
| Reset password | ✅ | Yes, also in parallel | Hashed, single-use, expiring token |
| Optimistic concurrency | ⚠️ | Yes | Users through `IdentityManager` only; not roles, and not `UserAccountManager` or a store |
| Personal data export | ❌ | - | |
| Custom validators and normalizer | ⚠️ | Yes (passwords) | `with_password_validator` adds one. The normalizer trait is not used |
| Custom user fields | ❌ | - | |

## Confirmation and tokens

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| Email and phone confirmation | ✅ | Yes, also in parallel | By a token that works once, for one address. No short codes |
| Token generation and validation | ⚠️ | Yes | Password reset, confirmation and sessions; no custom purposes |
| Change email or phone by token | ❌ | - | |
| Stored user tokens | ✅ | Yes, also in parallel | Values are stored as given, without expiry |

## Sign-in

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| Password sign-in | ✅ | Yes, also in parallel | Unknown users, wrong passwords and locked accounts look alike |
| Lockout after failures | ✅ | Yes, also in parallel | On for new users. [Existing users](upgrading.md#steps) need one statement |
| Lockout by an administrator | ✅ | Yes | `set_lockout_end`; independent of the failure count |
| Require confirmed email or phone | ✅ | Yes | |
| Two-factor flag | ⚠️ | Yes | No session is issued until the host, which has to check the second factor itself, calls `create_session_after_two_factor` |
| TOTP, recovery codes, remembered device | ❌ | - | |
| Passkeys | ❌ | - | |
| External login records | ⚠️ | Yes, also in parallel | Storage only |
| External login sign-in (OAuth/OIDC) | ❌ | - | |
| Sessions as bearer tokens | ✅ | Yes | Absolute limit, and an idle limit that is off by default. The time and method of the sign-in are recorded |
| Asking for the password again | ⚠️ | Yes, also in parallel | `confirm_password`, limited to five wrong ones. Nothing requires a fresh proof yet |
| Cookie authentication | ❌ | - | |
| Security stamp validation | ✅ | Yes | On every use of a session. `validate_security_stamp` for hosts with their own |
| Sign-out, here or everywhere | ✅ | Yes | |
| Refresh, list of active sessions | ❌ | - | |

## Roles and claims

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| Role create, update, delete, find by ID | ⚠️ | Yes | Names are unique whatever their case. No validation; a duplicate is a store error |
| Find role by name | ✅ | Yes | Whatever its case |
| User-role assignment | ✅ | Yes | By role ID |
| `is_in_role`, assignment by name, batches | ❌ | - | |
| User claims add, list, remove | ✅ | Yes | Removal is by user and claim ID, not type and value |
| Replace claim, users for claim | ❌ | - | |
| Role claims | ❌ | - | No entity or table |
| Claims principal | ✅ | Yes | `Principal`: ID, name, email, roles, claims. Role names match whatever their case, claims exactly |

## Axum integration

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| `IdentityError` as HTTP response | ✅ | Every variant | Generic messages |
| Session middleware, `AuthenticatedUser`, `BearerToken` | ✅ | Yes | |
| Role, claim and custom policies | ✅ | Yes | `Policy` and `authorize` |
| Ready-made endpoints | ❌ | - | `examples/axum_auth.rs` shows them |
| Service registration by builder | ❌ | - | `IdentityBuilder` only migrates and exports SQL |

## Data access

| Feature | Status | Tested | Notes |
| --- | --- | --- | --- |
| Bulk create, upsert, update, delete | ⚠️ | Yes | Limits differ between databases (DB-16) |
| Paging | ✅ | Yes | |
| Embedded migrations | ✅ | Yes | A failure on MySQL needs manual repair (DB-12) |
| Automatic migration option | ❌ | - | `auto_migrate` is never read |

## Implementation defects

Methods that exist but do not do what they promise. Security and database defects have their own documents.

| ID | Severity | Defect | Evidence |
| --- | --- | --- | --- |
| IMP-1 | Medium | Updating a role that no longer exists returns `Ok`. Fixed for users | Tested |
| IMP-2 | Low | `IdentityManager::update` reports a duplicate name or email as a store error, not as a duplicate. Validation, confirmation and removal are fixed | Tested |
| IMP-3 | High | A failed write leaves the caller's `UserAccount` changed. If `set_password` fails because of the database, the next save of that object stores the password. Fixed for `ConcurrencyFailure`, where the next save fails too | Tested |
| IMP-4 | Fixed | `confirm_email` and `confirm_phone_number` succeeded when there was no email or phone | Tested |
| IMP-5 | Medium | An unsupported stored hash is reported as a wrong password, not an error. So is any bcrypt hash when the `bcrypt` feature is off | Tested; feature-off case by reading |
| IMP-7 | Low | `set_two_factor_enabled` works although the crate has no second step. The host has to provide one, or the user cannot sign in | Tested |

## README corrections needed

| README says | Code does |
| --- | --- |
| Links to two licence files | Neither exists |
