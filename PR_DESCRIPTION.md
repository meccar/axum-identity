# PR: Consistent data integrity, race-free and uniform sign-in, password reset, sessions and Axum guards on three databases

> **Not ready for production.** No critical, high or medium finding is known to be open, but release gates are incomplete: see the [release decision](docs/PRODUCTION_RELEASE_DECISION.md). See [Remaining risks](#remaining-risks).

## Summary

- **Password reset** uses random tokens that work once, expire, and are stored as hashes. The security stamp is no longer accepted (SEC-2).
- **Sessions** are random tokens that can be revoked. They end with a changed password, user name, email address, phone number or two-factor setting, and with an administrator's lockout.
- **Axum**: `authenticate` middleware, the `AuthenticatedUser` extractor, and `authorize` with role, claim and custom policies. All optional behind the `web` feature.
- **Secrets stay inside.** `UserAccount` and `UserToken` can no longer be serialized or deserialized, and their `Debug` output is redacted (SEC-4, SEC-13).
- **The README example** no longer signs in anyone who sends a user name (SEC-16). README code is compiled, and a test runs the full example.
- **Sign-in and lockout** are safe against concurrent changes (SEC-1, SEC-5, SEC-6, SEC-11, SEC-14).
- **Sign-in does not tell who has an account**: unknown users, wrong passwords and locked accounts get the same answer after the same work (SEC-3).
- **Password hashing** no longer blocks the async runtime. Only a limited number run at once and 256 more may wait; the next request gets 503 (SEC-9).
- **Sessions say when and how the user signed in**, can end after a time without use (off by default), and can ask for the password again. Five wrong passwords inside a session end it.
- **Look-alike addresses** such as `mıke@x.com` no longer find `mike@x.com` (SEC-12), and claims and logins are removed only for the user they belong to (SEC-17).
- **Email and phone confirmation** needs a token that works once, for one user and address, and expires. Nothing else sets the flags, except methods called `*_without_proof` (SEC-7).
- **Password rules** are the same everywhere: 15 to 128 characters, no demanded kinds, and room for a check of your own (SEC-8). Weak or excessive hash settings are refused (SEC-18), and a hash is replaced only by a stronger one (SEC-10).
- **Browsers** get the session in a `__Host-` cookie. Requests from other sites get 403, also at the sign-in. Users can stay signed in, list their sessions and end one.
- **Rate limits** by address and account, in memory, with the client's address taken only from listed proxies.
- **Two-factor sign-in** with an authenticator app and recovery codes, behind the new feature `mfa`. No other way leads to a session while it is on. A code works once, guesses are limited in the database, and secrets are encrypted with a key of the application.
- **Changing the email address in a session** needs a proof of identity from the last 5 minutes.
- **An address can change only after the new one is confirmed**, with a token tied to the session that asked.
- **Red-team exercise:** one high and five medium findings, and many low ones, are [fixed and attacked again](docs/security/red-team/REMEDIATION_LOG.md).
- **Data integrity** is the same on all three databases: composite keys, replaceable tokens, upserts that cannot hit another user, unique role names, and exact external login keys (DB-3 to DB-6, DB-8 to DB-10, DB-13).
- **Migrations** are embedded, and the same behaviour is tested on SQLite, PostgreSQL and MySQL.

## Security fixes

| ID | Cause | Fix |
| --- | --- | --- |
| SEC-2 | The reset token was the security stamp: no expiry, no purpose, plain text | 256-bit token in the new table `security_tokens`, as a hash bound to user, purpose, stamp and expiry. One conditional `UPDATE` uses it up and changes the password |
| SEC-4, SEC-13 | One type was both database row and natural response or request body | No `Serialize` or `Deserialize`, redacted `Debug`, and `UserProfile` as the public form |
| SEC-15 | Email validation accepted line breaks | Whitespace and control characters are rejected |
| SEC-16 | There were no sessions, so the example trusted the user name | Real sessions, guards and a tested example |
| SEC-3 | Sign-in answered as soon as it knew the answer, and returned `LockedOut` and `NotAllowed` to anyone | One hash and the same statements for every attempt, one public result, and the reason in `SignInAttempt::failure` for logs. `NotAllowed` needs the right password and has to pass the lockout check |
| SEC-9 | Managers called the synchronous hasher on async threads | `spawn_blocking` behind a semaphore. The place is kept until the hash ends, also if the request is dropped |
| SEC-7 | `confirm_*` only set a flag, and `create`, `update` and a changed phone number got around even that | 256-bit tokens, hashed together with the address. One transaction confirms and uses up the token |
| SEC-8 | Two copies of the rules, one of them unused. Bytes counted, unique characters ignored, no maximum | One set of rules, tested through every way to set a password. `with_password_validator` for lists of common passwords |
| SEC-10 | bcrypt asked for a rehash every time, Argon2 after any difference, also a downgrade | Only if memory, total work, or the length of salt or hash is below the configured value |
| SEC-18 | Settings such as 8 KiB were accepted, `salt_len` was ignored | Limits, checked when the hasher is made. The error names the setting |
| SEC-5 | Sign-in worked on a copy read before hashing, wrote the whole copy back, and never checked it again | Saves require an unchanged `concurrency_stamp`. A sign-in is accepted by one conditional `UPDATE`, or starts again |
| SEC-14 | One column held both kinds of lockout | `lockout_end` belongs to administrators; automatic lockout has its own `auto_lockout_end` |
| SEC-11 | The failure count was read, changed and written back | Counted and locked in one statement |
| SEC-1 | Nothing turned lockout on | `create` does, unless `lockout.allowed_for_new_users` is false |

Causes, alternatives and why no explicit transaction is needed: [docs/security-model.md](docs/security-model.md). Its first table lists what the crate does by itself and what the host has to do.

Lockout lets anyone who knows a user name keep that user out for 5 minutes at a time. Only the host can limit attempts by IP address: see [the trade-off](docs/security-model.md#defaults-and-their-cost).

## Database fixes

| ID | Root cause | Fix |
| --- | --- | --- |
| DB-10 | The MySQL default collation ignores case and accents, also in the primary key of `user_logins`. Login key `abc` found the user of `aBc` | `utf8mb4_0900_bin` for login keys, token names, normalized names and emails, stamps and token hashes |
| DB-6 | `ON DUPLICATE KEY UPDATE` has no conflict target: an upsert by ID or email overwrote a user found through the user name | The statement fails if the row it found has other conflict columns. Only declared unique keys are accepted |
| DB-3 | The generic store knew one key column, `id`, and `Entity::id()` returned only the user ID for composite keys | `KEY_COLUMNS`, key types that hold the whole key, and conditions that fail when a part is missing |
| DB-4 | `set_token` was a plain insert | One upsert on the primary key, which contains the user. Runs again if MySQL picks it to end a deadlock |
| DB-5 | Nothing filled `normalized_name`, lookup used `name`, and unique indexes allow repeated `NULL`s | One rule, `normalize_role_name`, for saving, lookup and policies. Existing roles are migrated |
| DB-8 | The check for duplicates and the insert are two statements | After a failed write, the manager looks up who has the name or address, and returns `DuplicateUserName` or `DuplicateEmail` |
| DB-9, DB-13 | No index on `role_id`; partial unique indexes | A new index, and full unique indexes |
| DB-7 | `Uuid` was accepted as an ID, but SQLx sends it as binary to text columns | The compiler refuses it |
| DB-16 | Limits were left to the database | One set of limits, at most 200 rows for each statement, repeated keys refused |
| DB-17 | ID columns on MySQL had the default collation | Exact from the first migration |
| IMP-1 | Updating a role that no longer exists returned `Ok` | `sqlx::Error::RowNotFound` |
| IMP-5 | A stored hash in an unknown format looked like a wrong password | An error, and `DamagedHash` in the diagnosis of a sign-in. The caller sees no difference |
| IMP-3 | Methods changed the caller's user before the store had accepted the change | They work on a copy |

Registration itself could never overwrite a user: it is a plain `INSERT`. Details, the compatibility matrix and measurements: [docs/database-design.md](docs/database-design.md).

## Breaking changes

The crate is unreleased (0.1.0).

| Change | Affects | Why |
| --- | --- | --- |
| New passwords need 15 to 128 characters and 5 different ones, but no kinds of characters. **The compiler does not report this** | Registration pages and tests. [Keep the old rules](docs/upgrading.md#new-rules-for-passwords) with six options | SEC-8 |
| `confirm_email` and `confirm_phone_number` take a token, and moved from the trait to `IdentityManager` | Every caller. `*_without_proof` does what they did, if there is an address | SEC-7 |
| `create` and `update` answer `NotAllowed` if asked to set a confirmed flag. **The compiler does not report this** | Imports | SEC-7 |
| A changed user name or phone number ends all sessions, and a new number is unconfirmed | Hosts that keep the user signed in: start a new session | SEC-7 |
| `SecurityTokenStore::confirm_contact` is required | Custom stores | It has to be atomic, so there is no default |
| `Argon2PasswordHasher::new` refuses weak and excessive settings. `BcryptPasswordHasher` has a cost: use `default()` or `new(cost)` | Applications and tests with fast settings | SEC-18 |
| `verify_password`, `hash_password` and `check_password` of the trait are removed. Use the `_async` methods of `IdentityManager` | Every caller | They blocked the thread (SEC-9) |
| `Uuid` is no `IdentityId`. Use a type of your own that stores it as text | Hosts with `Uuid` IDs, which only worked on SQLite | DB-7 |
| **MySQL IDs match exactly, and `migrate` refuses databases made before that** | Existing MySQL databases: [move the data](docs/upgrading.md#ids-on-mysql). Host tables with a foreign key need the same collation | DB-17 |
| Text has the same limits on every database, null characters and repeated keys in an upsert are refused. **The compiler does not report this** | Longer values, which SQLite and PostgreSQL stored | DB-16 |
| User names and email addresses with letters outside ASCII are not found until `renormalize_users` has run once. **The compiler does not report this** | Existing databases with such users | SEC-12 |
| `IdentityError` and `SignInResult` are `#[non_exhaustive]` | Exhaustive matches | New reasons such as `Busy` and `InvalidCode` |
| `create_session_after_two_factor` and `set_two_factor_enabled` are removed. `create_session_with` refuses a second factor, and `create` and `update` a changed flag, with `NotAllowed`, **which the compiler does not report** | Hosts with a second factor of their own: [their users cannot sign in](docs/upgrading.md#two-factor) until it is reset | They took the host's word, so any mistake there was a way past the second factor |
| `remove_claim` and `remove_login` take the user's ID first | Callers and custom stores | SEC-17 |
| Sessions need a store with the new trait `SessionStore`, with twelve methods | Custom user stores that keep sessions | Its statements have to be atomic, so there is no default |
| `authenticate` and `password_sign_in` return `InvalidCredentials` for a locked account, not `LockedOut`, and `NotAllowed` only for the right password. **The compiler does not report this** | Code that shows a lockout message. Use `SignInAttempt::failure` for logs, not for the answer | SEC-3 |
| A `PasswordHasher` used in a manager has to be `'static` | Hashers that borrow data | It moves to another thread (SEC-9) |
| `Admin` and `admin` are one role, in `RoleManager`, `Policy::role` and `Principal::has_role` | Hosts with both: the migration stops until one is renamed. A policy for `admin` now also lets in members of `Admin` | DB-5 |
| Roles whose `normalized_name` does not belong to their name grant nothing. Existing roles with other than ASCII names have to be saved once | Such roles, and roles inserted with SQL | The unique index has not checked them, so one could pose as another role |
| On MySQL, names, emails, login keys and token names match exactly | Code that relied on loose matching | DB-10 |
| `Entity::id` returns `Self::Id`, not a reference. `UserRole`, `UserLogin` and `UserToken` use the new `UserRoleKey`, `UserLoginKey` and `UserTokenKey` | Custom entities and stores; calls to `find_by_id`, `delete` and `bulk_delete` for these three | A composite key is not a field that could be borrowed |
| `RoleStore::find_by_name` expects a normalized name | Custom role stores | Same rule as for users |
| `bulk_upsert` returns the number of entities given, and accepts only the primary key or `SqlEntity::UNIQUE_KEYS` | Custom entities with other unique keys: declare them | DB-6. MySQL counted a changed row twice |
| `create` and `update` return `DuplicateUserName` or `DuplicateEmail` where a race gave `Store` | Code that matched on `Store` | DB-8 |
| `set_token` replaces | Code that relied on the error | DB-4 |
| `UserAccount` and `UserToken` are not `Serialize` or `Deserialize` | Handlers, caches and exports that use them directly. Use `UserProfile` or a type of your own | Skipping fields would still let a request set protected ones |
| `reset_password` moved from the trait `TIdentityManager` to `IdentityManager`, and needs a store with `SecurityTokenStore` | Code generic over the trait, mocks, custom user stores. Calls on `IdentityManager` read the same | A required method on the user store would have broken every custom store, also those that never reset passwords |
| `reset_password` refuses the security stamp | Reset links sent earlier | SEC-2 |
| A changed email address, and `set_lockout_end(Some(_))`, end all sessions | Hosts that keep the user signed in: start a new session | A stolen session or token would outlive the change |
| `IdentityManager::update` validates a new name or email address, marks a new address unconfirmed, and refuses a new `password_hash` without a new `security_stamp` | Code that sets these fields and saves | It went around `set_email` and `set_password` |
| `UserAccountStore::set_lockout_end` takes `Option<AdministratorLockout>`, with the stamps to write | Custom stores | Lifting a lockout must not revive a stolen session |
| `UserAccount::lockout_end` and `set_lockout_end` take `Option<i64>`, Unix seconds, not text | Callers; JSON has a number, not a string | Text could not be stored on PostgreSQL or MySQL, and unreadable values were ignored. `i64` needs no date dependency and compares directly in SQL |
| New field `UserAccount::auto_lockout_end` | Code that builds the struct literally | One column cannot hold two lockouts with different rules (SEC-14) |
| `UserAccountStore` has six more required methods | Custom stores | They must be atomic. A default built from read and write would compile and leave SEC-5 and SEC-11 open |
| Stale saves return `ConcurrencyFailure`; saving a deleted user returns `UserNotFound` | Callers that ignored the possibility | The old behaviour was SEC-5 |
| `IdentityManager::update` ignores `lockout_end` and `access_failed_count` | Code that sets the field and saves: it gets `Ok`, and the value is **not** stored. Use `set_lockout_end` | A stale save must not lift an administrator's lockout |
| `SignInAttempt::user` is `None` for `RequiresTwoFactor`, and `TwoFactorAttempt::user` after a refusal. Use `needs_second_factor` and `refused_user`. **The compiler does not report this** | Every host with two-factor | A half sign-in was easily taken for a whole one (RT-205) |
| With two-factor on, `SignInManager::change_password` answers `ProofRequired` without a fresh proof. **The compiler does not report this** | Pages that change passwords | RT-201 |
| `change_email` answers `NotAllowed` with `require_confirmed_email`. **The compiler does not report this** | Use `generate_email_change_token` and `confirm_email_change` | RT-202 |
| Unknown or senseless options are errors when read with serde. **The compiler does not report this** | Files with misspelt or removed keys: the application does not start | RT-106 |
| `UserAccount::new` turns lockout on. **The compiler does not report this** | Users stored without the manager | RT-104 |
| Options and types that did nothing are removed, such as `auto_migrate`, `require_unique_email`, `IdentityConfig` and `is_persistent` of `sign_in` | [The list](docs/upgrading.md#code-that-no-longer-compiles) | They promised what they did not do |
| `MigrationError` is `#[non_exhaustive]`, with a new `PartiallyApplied` | Exhaustive matches | A half-finished MySQL migration needs its own instructions |

Changes in behaviour with the same signature are listed in [docs/upgrading.md](docs/upgrading.md#changes-in-behaviour).

New API from the red-team fixes: `SignInManager::{from_identity_manager, generate_email_change_token, confirm_email_change}`, `SessionStore::confirm_email_in_session` (required), `TokenPurpose::EmailChange`, `Policy::recently_authenticated`, `Principal::{email_confirmed, two_factor_enabled}`, `IdentityOptions::validate`, `SignInAttempt::needs_second_factor`, `TwoFactorAttempt::refused_user`, `IdentityError::InvalidPhoneNumber`.

New API for confirmation and passwords: `IdentityManager::{generate_email_confirmation_token, generate_phone_confirmation_token, confirm_email, confirm_phone_number, confirm_email_without_proof, confirm_phone_number_without_proof, with_password_validator}`, `SignInManager::with_password_validator`, `PasswordHasher::check_input` (with a default), `PasswordOptions::max_length`, `TokenOptions::{email_confirmation_lifetime_secs, phone_confirmation_lifetime_secs}`, `TokenPurpose::{EmailConfirmation, PhoneConfirmation}`, `IdentityError::InvalidPhoneNumber`, `BcryptPasswordHasher::{new, DEFAULT_COST}`, `Contact` and `ContactConfirmation`.

New API for storage: `UserRoleKey`, `UserLoginKey`, `UserTokenKey`, `normalize_role_name`, `Repository::exists` (with a default), `SqlEntity::{KEY_COLUMNS, UNIQUE_KEYS, texts}` (with defaults), `TextLimit`, `TextColumn`, `SqlKey` and `KeyBinder`.

New API for browsers and limits: `web::auth::{authenticate_with, SessionTransport, SessionToken}`, `web::cookie::{SessionCookieOptions, SessionCookie}`, `web::csrf::{CookieSessions, csrf_token}`, `web::limit::{client_address, limit_address, ClientAddress, TrustedProxies, AddressLimit, TooManyRequests}`, `web::InvalidSetting`, `RateLimiter`, `InMemoryRateLimiter`, `ActionLimits`, `LimitedAction`, `LimitKey`, `Quota`, `Decision`, `SignInManager::{change_email, find_recently_authenticated_user, list_sessions, revoke_session_by_id}`, `SessionStart::persistent`, `SessionInfo::{authenticated_within, started_at, last_used_at}`, `Policy::{second_factor, authenticated_within}`, `TokenOptions::{persistent_session_lifetime_secs, fresh_proof_secs}` and `IdentityError::ProofRequired`.

New API for two-factor: `TwoFactorManager`, `SecondFactor`, `TwoFactorAttempt`, `TwoFactorFailure`, `TwoFactorStatus`, `Enrollment`, `TwoFactorEnabled`, `SecretKeys` and `SecretKeyError` (all with `mfa`), `SecretProtector`, the store trait `TwoFactorStore`, `IdentityManager::disable_two_factor_without_proof`, `AuthMethod::RecoveryCode`, `LimitedAction::SecondFactor`, `TokenPurpose::TwoFactor`, `SessionCookieOptions::find_token`, `IdentityError::{InvalidCode, TwoFactorNotSetUp, SecretProtection}`.

New API for sessions: `SignInManager::{create_session_with, confirm_password, change_password}`, `SessionStart`, `AuthMethod`, `SessionInfo`, `Principal::session`, `TokenOptions::session_idle_secs`, `HashingOptions::max_waiting`, `IdentityError::Busy`, `IdentityManager::renormalize_users`, `RenormalizedUsers` and the trait `SessionStore`.

New API for sign-in: `SignInManager::{authenticate, create_session, find_session_user, revoke_session, revoke_sessions, validate_security_stamp}`, `IdentityManager::{generate_password_reset_token, delete_expired_tokens}`, `SecretToken`, `TokenPurpose`, `TokenOptions`, `UserProfile`, `Principal`, `Policy`, `SignInAttempt`, `SignInFailure`, `HashingOptions` (`IdentityOptions::hashing`), `IdentityManager::{hash_password_async, verify_password_async, check_password_async}`, `AdministratorLockout`, the traits `SecurityTokenStore`, `AuthorizationStore` and `SessionAuthenticator`, and the module `web::auth`.

## Deployment

**Stop every old instance, back up, migrate, then turn lockout on for existing users.** Rolling deployment is not supported: an old instance starts normally on the new schema, still accepts the security stamp as a reset token, and can erase an administrator's lockout. There are no down migrations; going back means restoring the backup. Follow [docs/upgrading.md](docs/upgrading.md).

`20261225000200` adds the table `security_tokens` and changes no existing table. `20261225000300` (to `…06` on MySQL) fills in role names, replaces indexes, and changes collations on MySQL, which rebuilds five tables. `20261225000400` adds columns and two indexes to `security_tokens`. `20261226000100` (and `…01` on MySQL) adds the tables `user_totp` and `user_recovery_codes`.

**After migrating, call `renormalize_users` once before the application starts**: see [Names and email addresses](docs/upgrading.md#names-and-email-addresses).

**Before upgrading, look for roles that differ only in case, and for role names outside ASCII**: see [Roles](docs/upgrading.md#roles).

## Implementation notes

- IDs are stored as text: `TEXT`, or `VARCHAR(36)` on MySQL. `String` IDs work everywhere, and so does an ID type of the host that is stored as text. `Uuid` and `i64` are not an `IdentityId`.
- `lockout_end` and `auto_lockout_end` are `BIGINT`, or `INTEGER` with a type check on SQLite.
- `sha2` and `unicode-normalization` are new direct dependencies. SQLx already uses `sha2` everywhere, and `unicode-normalization` with PostgreSQL; SQLite and MySQL builds gain it and `tinyvec`. `log`, `serde_json` and `tower` are for tests only. The optional feature `mfa` adds `chacha20poly1305`, `aead`, `poly1305` and `universal-hash`, and uses `hmac` and `sha1`, which `Cargo.lock` had already.
- Each request with a token costs one statement. Nothing is cached, so a revocation or role change applies at once.
- SQLite `migrate()` takes the write lock only when a migration is pending.
- SQLite identifiers are quoted with backticks. SQLite reads an unknown name in double quotes as a string, which broke connections opened before an upgrade.
- MySQL cannot roll back DDL, so each new MySQL file holds one statement. [Repairing a partial migration](docs/database-design.md#repairing-a-partial-mysql-migration) is documented.
- SQLx enables `PRAGMA foreign_keys` on SQLite by default. The migrations declare foreign keys for all child tables.

## Verification

Run on 27 December 2026 on macOS, on the final code. The servers were real: PostgreSQL 17 and MySQL 8.4 in containers.

**Executed and passed**

| Tests | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| All features | 337 | 321 | 327 |
| One backend alone, no other feature | 263 | 256 | 262 |

Plus 84 unit tests, the statement count and 31 documentation tests. Each database was also tested with `web`, `bcrypt` and `mfa` alone. All numbers and what they belong to: [release decision](docs/PRODUCTION_RELEASE_DECISION.md#results).

- **Performance:** a request with a session takes one statement instead of three, and about 2.4 times as many are answered on each database. Hashing is unchanged. [Benchmarks](docs/performance-benchmarks.md).
- `make format-check lint check`, `cargo check` on Rust 1.94.1, `cargo doc` with warnings as errors, and `cargo audit --no-fetch` with the local advisory database.
- Protections were removed one at a time to see whether a test notices. For confirmation, passwords and hashers: 44 changes, 43 noticed. The other is an early exit in the manager whose condition the store checks again. For browser sessions and limits: 55 changes, 51 noticed. The other four led to better tests, which notice them. For two-factor sign-in: 43 changes, 41 noticed at first, and all after two more tests.
- **GitHub Actions**: every job passed on `816cbba` (run 51756122449) and on `abac764` (run 51763324137), and on `7c697ff`. The changes since have not run there.

**Executed and failed**

- The GitHub Actions run for `266a11b`, an earlier commit of this branch, failed in "Tests on every database". The two later runs passed. The log needs a sign-in, so the cause is **not known**. It could not be reproduced here. A migration test with a 5 second limit is a suspect, and now has 60.
- `cargo doc` on `816cbba` failed on a redundant link. Fixed.

**Not executed**

- GitHub Actions for the latest changes.
- **Two-factor with real authenticator apps.** The codes agree with RFC 6238 and with a separate calculation.
- MariaDB, other versions of MySQL, and Windows. PostgreSQL 16 ran an earlier state of this branch, not this one.
- Load over a real network, or for longer than minutes. The queue for hashing was tested with 2,000 sign-ins at once on one machine.

**Needs external infrastructure:** the PostgreSQL and MySQL tests need servers. Without `TEST_POSTGRES_URL` and `TEST_MYSQL_URL` they print `NOT RUN` and pass; `REQUIRE_DB_TESTS=1` makes that a failure.

## Remaining risks

| ID | Severity | Risk |
| --- | --- | --- |
| SEC-7 | Low, what is left | No short phone codes |
| RT-601 | Low, what is left | Someone who knows the password can pause the authenticator: offer a recovery code or a reset |
| SEC-8 | Low, what is left | Common passwords are blocked only if the host adds a check |
| SEC-3 | Low, what is left | A counted failure commits a row, which took 0.6 to 3 ms longer. **Hashes from an import or with other settings take a different time**, until the user next signs in, or for good if they are stronger. Registration reveals taken names |

Not built in: OAuth or OIDC, and rate limits shared by several instances.

The full lists are in [docs/security-model.md](docs/security-model.md) and [docs/database-design.md](docs/database-design.md), and the plan in [docs/implementation-roadmap.md](docs/implementation-roadmap.md). Next are the release gates.

## Appendix: entity and backend audit

### SqlEntity schema source of truth

| Entity             | TABLE           | COLUMNS (in bind order)                                                                                                                                                                                                                                                    | ID_COLUMN                                                                               | Rust field types                                                                                                                                                                                               |
| ------------------ | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `UserAccount<TId>` | `user_accounts` | `id`, `user_name`, `normalized_user_name`, `email`, `normalized_email`, `email_confirmed`, `password_hash`, `security_stamp`, `concurrency_stamp`, `phone_number`, `phone_number_confirmed`, `two_factor_enabled`, `lockout_end`, `auto_lockout_end`, `lockout_enabled`, `access_failed_count` | `id`                                                                                    | `TId`; `Option<String>`; `Option<String>`; `Option<String>`; `Option<String>`; `bool`; `Option<String>`; `Option<String>`; `Option<String>`; `Option<String>`; `bool`; `bool`; `Option<i64>`; `Option<i64>`; `bool`; `i32` |
| `Role<TId>`        | `roles`         | `id`, `name`, `normalized_name`, `concurrency_stamp`                                                                                                                                                                                                                       | `id`                                                                                    | `TId`; `Option<String>`; `Option<String>`; `Option<String>`                                                                                                                                                    |
| `UserRole<TId>`    | `user_roles`    | `user_id`, `role_id`                                                                                                                                                                                                                                                       | None. `KEY_COLUMNS`: `user_id`, `role_id`                               | `TId`, `TId`                                                                                                                                                                                                   |
| `UserClaim<TId>`   | `user_claims`   | `id`, `user_id`, `claim_type`, `claim_value`                                                                                                                                                                                                                               | `id`                                                                                    | `TId`; `TId`; `Option<String>`; `Option<String>`                                                                                                                                                               |
| `UserLogin<TId>`   | `user_logins`   | `login_provider`, `provider_key`, `provider_display_name`, `user_id`                                                                                                                                                                                                       | `KEY_COLUMNS`: `login_provider`, `provider_key` | `String`; `String`; `String`; `TId`                                                                                                                                                                            |
| `UserToken<TId>`   | `user_tokens`   | `user_id`, `login_provider`, `name`, `value`                                                                                                                                                                                                                               | `KEY_COLUMNS`: `user_id`, `login_provider`, `name`        | `TId`; `String`; `String`; `Option<String>`                                                                                                                                                                    |

No `RoleClaim` or role-claim entity exists in the repository.

### Existing SQLite/manual-DDL/concrete-backend audit

Before implementation:

- `README.md`: hard-coded `SqlitePool::connect("sqlite::memory:")`; hand-written `CREATE TABLE user_accounts` through `sqlx::query`; stale SQLite-only setup and migration text.
- `examples/basic.rs`: already features a backend alias, but did not migrate; no manual DDL. It used concrete SQLx aliases only in existing `#[cfg(feature = ...)]` blocks.
- `src/infra/stores/base_store.rs`: switches only on `DB::NAME` and names `SQLite`, `PostgreSQL`, and `MySQL` in generic SQL logic.
- `src/infra/helpers/dialect.rs`: concrete `sqlx::Postgres`, `sqlx::Sqlite`, and `sqlx::MySql` implementations are gated by matching Cargo features.
- `src/infra/helpers/rows_affected.rs`: concrete SQLx result types are gated by backend features.
- `src/infra/helpers/table_entity.rs`: concrete SQLite row support is gated.
- `src/core/config.rs`: enum names `Sqlite` and `Postgres`, but no concrete sqlx backend names.
- No manual `CREATE TABLE`, `CREATE INDEX`, or `sqlx::query` usage existed under `src/` outside the README before this change.

### Concrete SQLx backend names outside feature gates

- The audit found no concrete `sqlx::Sqlite`, `sqlx::Postgres`, or `sqlx::MySql` names outside gated blocks under `src/`; existing concrete references are in feature-gated files or gated example aliases.
- `README.md` also named SQLite/PostgreSQL/MySQL, as documentation, and is updated to backend-specific setup below.
