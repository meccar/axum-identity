# Architecture

Audited at commit `6e110b8` and updated with each change since.

## Overview

The crate is a library: the host application owns the connection pool, and the HTTP routes.

```mermaid
flowchart TD
    app[Host application] --> services
    app --> web
    subgraph crate[axum-identity]
        web["web: middleware, extractors, HTTP responses"]
        services["services/identity: managers"]
        core["core: traits, entities, errors, options"]
        infra["infra: stores, hashers, migrations"]
        web --> core
        services --> core
        services -- "default hasher" --> infra
        infra --> core
        core -. "SqlEntity uses ColumnBinder" .-> infra
    end
    infra --> db[(SQLite / PostgreSQL / MySQL)]
```

| Layer | Responsibility | Depends on |
| --- | --- | --- |
| `core` | Traits, entities, options, errors, tokens, principal and policies | `sqlx` types, and `infra` in one place |
| `services` | Validation, normalization, password and lockout rules | `core`, plus `infra` for the default hasher |
| `infra` | SQL, dialects, hashing, migrations | `core`, `sqlx`, `argon2`, `bcrypt` |
| `web` | Session middleware, extractors, guards, HTTP status mapping | `core`, `axum`, and `services` for one re-export |

`core` does not depend on Axum, which meets the README goal. It is not independent of persistence:

- Entities derive `sqlx::FromRow`.
- `core/abstractions/sql_entity.rs` imports `ColumnBinder`, `KeyBinder` and `DbId` from `infra::helpers`, so `core` and `infra` depend on each other.

## Main types

**Managers** hold a store and are generic over the ID and store types.

| Manager | Role |
| --- | --- |
| `IdentityManager<TId, TStore, H>` | Users: creation, passwords, email, phone, lockout, stamps |
| `SignInManager<TId, TStore, H>` | Wraps `IdentityManager`; evaluates a sign-in, and issues, checks and revokes sessions |
| `TwoFactorManager<TId, TStore, P, H>` (feature `mfa`) | Wraps `SignInManager`; challenges, authenticators and recovery codes. `P` encrypts the secrets |
| `UserAccountManager` | Thin pass-through to the user store. No validation or normalization |
| `RoleManager` | Normalizes role names. No other rules |
| `UserRoleManager`, `UserClaimManager`, `UserLoginManager`, `UserTokenManager` | Thin pass-throughs to their stores |

`UserAccountManager` and `IdentityManager` both have `create` and `update`. Only the `IdentityManager` versions validate, normalize, hash, set stamps and refuse stale copies.

**Stores.** `BaseStore<DB, E>` implements `Repository<E>` for any `E: SqlEntity<DB>`: CRUD, bulk operations and paging. Each entity file supplies `SqlEntity` (table, columns, binding) and a specialized trait such as `UserAccountStore`. The `Sql*Store` names are type aliases of `BaseStore`.

**IDs.** `IdentityId` is implemented for `String` (ULID). A type of the host works if it is stored as text of at most 36 characters. `DbId<DB>` adds the SQLx bounds.

**Dialects.** `Dialect` supplies identifier quoting. Its `placeholder` and `SUPPORTS_RETURNING` members are never used. Upsert syntax and bind limits are chosen by matching on `DB::NAME`.

**Errors.** `IdentityError<E>` wraps the store error. `web/error.rs` maps it to generic messages and never exposes store or hashing detail.

## Flows

### Create user (`IdentityManager::create`)

1. Validate the user name and check for a duplicate normalized name.
2. If an email is set, validate it, and check for a duplicate if `require_unique_email` is on.
3. Validate and hash the password.
4. Set normalized values, security stamp and concurrency stamp, turn lockout on unless the options say otherwise, then insert.

The duplicate checks are separate queries, so a concurrent insert is caught by the unique index and surfaces as `IdentityError::Store` (HTTP 500), not `DuplicateUserName` (409).

### Password sign-in (`SignInManager::authenticate`)

1. Look up by normalized name.
2. Verify the password, whatever the state of the user. For an unknown user, or one without a password, hash the given one instead, so that it takes as long.
3. Unknown or locked: `InvalidCredentials`. The real reason is in `SignInAttempt::failure`, for logs only. If the password is wrong, also `InvalidCredentials`, and if `lockout_on_failure` is true, `access_failed` counts it in one statement.
4. If it is right, `complete_sign_in` accepts it in one statement: only if both stamps are still as they were and the user is not locked out. The same statement clears the failure count, except with two-factor on or a confirmation missing. An outdated hash is replaced afterwards, in a statement of its own.
5. If that matches no row, the user changed during hashing: start again from step 1, at most 3 times, then return `ConcurrencyFailure`. The same hash is not verified twice.
6. Confirmation required but missing: `NotAllowed`. Only after step 4, because it confirms the password.

Hashing runs on Tokio's blocking threads, at most `hashing.max_concurrent` at a time for a manager and its clones, and `hashing.max_waiting` more may wait (`services/identity/hashing.rs`). The next gets `Busy`. No database connection is held meanwhile.

`password_sign_in` does the same and returns only the result. `authenticate` also returns the user that was verified, which a host needs for a session: see [SEC-5](security-model.md). Neither issues a session: that is the next step. `sign_in` ignores `is_persistent`.

### Sessions and protected routes

```mermaid
sequenceDiagram
    participant C as Client
    participant A as authenticate (middleware)
    participant S as SignInManager
    participant D as Database
    participant H as Route
    C->>A: Authorization: Bearer token
    A->>S: authenticate_session(token)
    S->>D: user with a live token of this hash
    S->>D: role names and claims
    S-->>A: Principal, or none
    A->>H: request, with the principal if there is one
    H-->>C: 200, or 401 / 403 from the extractor or authorize
```

1. `create_session_with(&user, start)` checks the user again and stores the hash of a new random token, when and how the user signed in, and an idle limit if there is one. `create_session` leaves the time and methods unknown.
2. `find_session_user` accepts a token only if it has passed neither of its limits, was issued under the user's current security stamp, and no administrator has locked the user.
3. `authenticate` looks up the user on every request that carries a token: three queries. With an idle limit, a write is added at most once per tenth of it. This is the price of revocations and role changes that apply at once; nothing is cached.
4. `authenticate_with` also takes the token from a cookie. Before it asks the database, it refuses unsafe requests from other origins with 403, signed in or not. If the host wants a CSRF token too, it is checked once the session is known to be valid.
5. Neither refuses a request for a bad token. `AuthenticatedUser` and `authorize` do. A database error is a 500, and the route does not run.

| Decision | Reason |
| --- | --- |
| Opaque tokens in a table, not JWT | They can be revoked, and need no signing key or new dependency |
| `Principal` and `Policy` in `core` | Any framework can use them. `web` only connects them to Axum through the trait `SessionAuthenticator` |
| The middleware's request extension has a private type | No other code can mark a request as signed in, and a missing layer means 401 |
| Cookies and the CSRF check are one layer | A cookie without the check is unsafe, and a layer of its own can be forgotten or put in the wrong place |
| Only the scheme `Bearer` is exempt from the check | A browser never sends it by itself, but it does add `Basic` |
| Policies see only the user | Rules about a record need the record, so they belong in the handler |

### Proving one's identity again

`confirm_password` and `change_password` of `SignInManager` work inside a session. So do `change_email`, which needs a fresh proof, and `confirm_identity` of `TwoFactorManager`, which takes a code as well.

1. Read the live session and its user, and take a place in the hashing queue. A full queue ends it here, uncounted.
2. Count the attempt in the session, in one statement that refuses the sixth. Only then check the password.
3. Wrong: the fifth deletes the session. A hasher that fails gives back this one attempt.
4. One transaction locks or changes the user first and then gives the session a new token and a count of zero, on the condition that both are as they were. The new security stamp ends all other sessions.

### Rate limits

`core::rate_limit` holds the trait `RateLimiter`, the keys (hashes of an action with an address, a name or both), and `InMemoryRateLimiter`. `web::limit` finds the client's address and answers 429. The managers apply no limit by themselves: they do not know the address. The handler asks before it calls `authenticate`, so a refused attempt costs neither a hash nor a query. See [the design](rate-limiting-design.md).

### Password reset

`generate_password_reset_token` stores the hash of a token. `reset_password` checks it, hashes the new password, and then changes the password in one statement that checks the token again. See [SEC-2](security-model.md).

### Changing a user

`update` and every method that uses it write all columns except `access_failed_count`, `auto_lockout_end` and `lockout_end`, on the condition that `concurrency_stamp` is still the one that was loaded. Each save renews the stamp, and so does an administrator's lockout. Failed sign-ins, automatic lockouts and hash upgrades do not, so strangers cannot make other changes fail.

`update` also compares the user with the stored row: a new user name, email address or phone number renews the security stamp, which ends sessions and pending resets. A changed two-factor setting is refused. A different password hash without a new stamp is refused, because it usually means that a sign-in upgraded the hash in the meantime.

### Migrations

`migrate(&pool)` picks the embedded migrator by backend and records history in `_sqlx_identity_migrations`, with `ignore_missing` on, so it can share a database with the application's own migrations.

Instances may call it at the same time. SQLite takes the write lock when a migration is pending; PostgreSQL and MySQL use SQLx's lock on a connection that is closed afterwards, so an error or a cancelled call cannot leave it held.

## Extension points

| To customize | Implement | Limits |
| --- | --- | --- |
| Password hashing | `PasswordHasher` | Synchronous. The managers call it on blocking threads, so it may take its time, and must not need the async runtime |
| Persistence | `Repository<E>` plus the entity's store trait. For users also `SecurityTokenStore` (reset), `SessionStore` (sessions), `AuthorizationStore` (roles in the principal) and `TwoFactorStore` | All nine `Repository` methods are required |
| Authorization rule | `Policy::new` | Synchronous; sees only the principal |
| Session check for Axum | `SessionAuthenticator` | One per application |
| ID type | `IdentityId` (and `DbId<DB>` for the SQL stores) | Text of at most 36 characters |
| Password validation | `PasswordValidator` | In addition to the options. Must not wait for anything |
| Normalization | None yet | `LookupNormalizer` exists, but no manager takes one |

## API findings

From building a small register and login app against the crate. It type-checks, but most fixes change public API, so they belong before the first release.

| ID | Impact | Finding |
| --- | --- | --- |
| API-1 | High | Generic code cannot tell a duplicate from an outage for roles, claims and logins: both are store errors. Fixed for users. The error chain is lost because `Store` has no source |
| API-2 | High | `UserAccountManager` looks like the main entry point but skips every rule. |
| API-3 | High | Each `T*` manager trait has one implementation, must be imported to call anything, cannot be used as `dyn`, and makes each new method a breaking change |
| API-4 | High | `IdentityBuilder` does not build managers and drops the options given to it. `with_key::<i64>()` compiles but can never work |
| API-5 | High | Policy failures are English strings that the HTTP layer discards, and two types are named `IdentityError` |
| API-6 | High | Internal modules are public, while `SqlUserAccountStore`, `PasswordHasher`, `IdentityId` and `UserAccountStore` are missing from the root. `use axum_identity::*` shadows the standard `core` |
| API-7 | Medium | A custom user store needs 17 methods, 4 of which (`bulk_*`) no manager calls. `FailedAccess` and `SignInCompletion` have no constructor, so it cannot be tested alone |
| API-8 | High | Entities can be built as literals, so adding a field breaks callers |
| API-9 | Medium | `IdentityManager::new` needs type annotations for the hasher, and `UserAccount::create` for the ID |
| API-10 | Medium | Unused public items (next section) |
| API-11 | Low | No crate-level documentation; 312 public items undocumented |
| API-12 | Low | SQLite is on by default, so PostgreSQL and MySQL users must turn it off |

Worth keeping: static `impl Future + Send` traits, managers that are cheap to clone and work as Axum `State`, one generic `BaseStore`, `SignInResult` as a value, and Axum confined to `web`.

## Declared but not connected

| Item | Status |
| --- | --- |
| `IdentityOptions::auto_migrate` | Never read; `IdentityBuilder` does not migrate by itself |
| `IdentityBuilder::options`, `with_key` | Stored only. The builder does not construct managers |
| `IdentityConfig`, `DatabaseProvider`, `IdentityIdType` | Not used by any behaviour. `IdentityIdType::Int64` has no `IdentityId` implementation |
| `LookupNormalizer` and its default | No manager takes one |
| `is_persistent` of `TSignInManager::sign_in` | Ignored |
| `Dialect::placeholder`, `Dialect::SUPPORTS_RETURNING` | Not used |
| `Role::concurrency_stamp` | Stored, never compared |
| `IdentityResult`, `IdentityErrorDescription` | Never produced |
| `generate_random_bytes` | Not used |
| `infra/helpers/table_entity.rs` | Not declared as a module, so not compiled |

## Testing and CI

- `tests/contract` holds the behaviour every backend must share. Each of `tests/{sqlite,postgres,mysql}.rs` compiles it against its own database, and each test gets a database of its own.
- PostgreSQL and MySQL tests need `TEST_POSTGRES_URL` and `TEST_MYSQL_URL`. Without them they print `NOT RUN` and pass; with `REQUIRE_DB_TESTS=1` they fail.
- `tests/contract/http.rs` sends requests through the Axum layer. `tests/sqlite/example.rs` runs the example application.
- The Rust code in the README is compiled as documentation tests.
- Rules that need no database are unit tests beside the code or in `services/identity/tests`.
- CI runs lint and tests on each backend alone, SQLite with one optional feature at a time, all features on all three databases, and a build with Rust 1.94.

## Repository housekeeping

- `LICENSE-MIT` and `LICENSE-APACHE` are linked from the README but missing.
- `identity.db` and `rust-analyzer.check.command/` are committed, empty, and not ignored.
