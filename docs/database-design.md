# Database design and compatibility

Audited at commit `6e110b8` and updated with each fix since. "Live" results come from running the crate against in-memory SQLite, `postgres:17` and `mysql:8.4` (default SQL mode).

## Schema

```mermaid
erDiagram
    user_accounts ||--o{ user_roles : has
    roles ||--o{ user_roles : has
    user_accounts ||--o{ user_claims : has
    user_accounts ||--o{ user_logins : has
    user_accounts ||--o{ user_tokens : has
    user_accounts ||--o{ security_tokens : has
    user_accounts ||--o| user_totp : has
    user_accounts ||--o{ user_recovery_codes : has
```

| Table | Primary key | Other indexes |
| --- | --- | --- |
| `user_accounts` | `id` | Unique `normalized_user_name`, unique `normalized_email` |
| `roles` | `id` | Unique `normalized_name` |
| `user_roles` | `user_id`, `role_id` | `role_id` |
| `user_claims` | `id` | `user_id` |
| `user_logins` | `login_provider`, `provider_key` | `user_id` |
| `user_tokens` | `user_id`, `login_provider`, `name` | None |
| `security_tokens` | `token_hash` | `user_id`, `expires_at`, `idle_expires_at`, `session_id` (unique on SQLite and PostgreSQL) |
| `user_totp` | `user_id` | None |
| `user_recovery_codes` | `user_id`, `code_hash` | None |

On MySQL, the index on `session_id` is not unique. Each new token for a session changes the primary key, so MySQL writes the index entry again. In a unique index it looks for duplicates and locks the gap next to the entry. IDs of sessions that started at the same time are neighbours, and their users deadlocked. The IDs are random, so nothing relies on the index to refuse a duplicate.

No unique index has a `WHERE` clause. Each allows any number of `NULL`s, so users without an email address do not collide.

All child tables cascade when the user or role is deleted. There is no role-claims table.

`security_tokens` holds password reset tokens, confirmation tokens, sessions and two-factor challenges, as hashes. It has no entity: `SecurityTokenStore` reads and writes it in statements that also check the user, and `SessionStore` those for sessions. See [SEC-2](security-model.md).

These columns are used by sessions and two-factor challenges only. A challenge becomes a session in the same row:

| Column | Meaning. `NULL` in every session from before it existed |
| --- | --- |
| `session_id` | Identifies the session. It is no credential, and stays when the token changes |
| `authenticated_at`, `auth_methods` | When and how the user last proved who they are, such as `pwd mfa`. `NULL` means not known |
| `idle_expires_at` | When the session ends without use. `NULL` means no such limit |
| `last_used_at` | Written together with the idle limit, so it can be a tenth of that limit old |
| `attempts` | Passwords tried inside the session, or codes at the challenge. Never `NULL` |

`user_totp` and `user_recovery_codes` have no entity either. `TwoFactorStore` reads and writes them:

| Column of `user_totp` | Meaning |
| --- | --- |
| `secret` | Encrypted by the `SecretProtector`. `NULL` until the first code was accepted |
| `pending_secret`, `pending_expires_at` | A new one that waits for its first code |
| `last_used_step` | The 30 seconds that the last accepted code belongs to. Only later ones are accepted |
| `failed_count` | Wrong codes in a row |
| `window_start`, `window_failures`, `previous_failures` | Wrong codes in the current window of 30 days and in the one before |
| `retry_after` | The end of a pause |
| `confirmed_at` | When the authenticator was set up |

`user_recovery_codes` keeps used codes, with `used_at`, until new ones replace them all.

## Column types

| Rust type | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| ID (`TId`), always text | `TEXT` | `TEXT` | `VARCHAR(36)`, exact |
| `Option<String>` text | `TEXT` | `TEXT` | `VARCHAR(256)`; `VARCHAR(128)` for the provider of a login or token; `TEXT` for `password_hash`, claim and token values |
| `lockout_end`, `auto_lockout_end`: `Option<i64>`, seconds since the Unix epoch | `INTEGER`, checked | `BIGINT` | `BIGINT` |
| `created_at`, `expires_at` and the other times in `security_tokens`: `i64`, seconds since the Unix epoch | `INTEGER` | `BIGINT` | `BIGINT` |
| `bool` | `BOOLEAN` | `BOOLEAN` | `TINYINT(1)` |
| `i32` | `INTEGER` | `INTEGER` | `INTEGER` |

## Text comparison

| | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| IDs, normalized names and emails, external login keys, token names, stamps, token hashes, session IDs | Exact | Exact | Exact (`utf8mb4_0900_bin`) |
| Display names, claims | Exact | Exact | Ignores case and accents; the crate never compares them in SQL |

`utf8mb4_0900_bin` also keeps trailing spaces apart, which the older `utf8mb4_bin` does not.

What counts as the same name is decided in Rust, before the database sees it:

| Value | Rule |
| --- | --- |
| User name, email address, role name | Trim ASCII whitespace, compose characters (Unicode NFC), upper case. A character that would become ASCII, such as `ı`, `ß` or the Kelvin sign, stays as it is, so `admın` is not `admin`. For roles this is public as `normalize_role_name` |
| External login provider and key, token provider and name, claims | None. Only the same characters match, because only the provider knows what its keys mean |

## Longest values

The same on every database, checked before anything is sent (`SqlEntity::texts`). A value that is too long, or contains a null character, gives `sqlx::Error::InvalidArgument`, which names the column and not the value.

| Value | Limit |
| --- | --- |
| IDs | 36 characters |
| Provider of a login or token | 128 characters |
| Names, email addresses, phone numbers, keys, stamps | 256 characters |
| Password hashes, claim types and values, token values | 65,535 bytes |

The managers refuse names and addresses that are too long before that, with `InvalidUserName` and `InvalidEmail`. **On SQLite and PostgreSQL, a longer value from before can still be read, but its row cannot be saved** until it is shortened.

## Compatibility matrix

✅ works · ⚠️ works with a caveat · ❌ fails · 🔍 from reading the code, not run

| Capability | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| Compiles and lints alone | ✅ | ✅ | ✅ |
| Migrations, run twice | ✅ | ✅ | ✅ |
| Migrations started by several instances at once | ✅ | ✅ | ✅ |
| Recovery after a failed migration | ✅ | ✅ | ⚠️ [manual repair](#repairing-a-partial-mysql-migration) |
| `migrate()` after running the exported files | ❌ by design (DB-15) | ❌ by design (DB-15) | ❌ by design (DB-15) |
| Create user | ✅ | ✅ | ✅ |
| Update user (password, email, lockout, any field) | ✅ | ✅ | ✅ |
| Lockout after repeated failures, also in parallel | ✅ | ✅ | ✅ |
| Password change during a sign-in | ✅ | ✅ | ✅ |
| Password reset: once per token, also in parallel | ✅ | ✅ | ✅ |
| Sessions, roles and claims on protected routes | ✅ | ✅ | ✅ |
| Read a user whose `lockout_end` is set | ✅ | ✅ | ✅ |
| External logins, names, emails and tokens match exactly | ✅ | ✅ | ✅ |
| IDs match exactly | ✅ | ✅ | ✅ |
| The same limits for text, and no null characters | ✅ | ✅ | ✅ |
| A transaction of the crate whose request is given up leaves nothing behind | ✅ | ✅ | ✅ (DB-18) |
| Any other statement of the crate whose request is given up leaves the pool its connection | ✅ | ✅ | ✅ (DB-19) |
| Batches larger than a MySQL packet | ✅ | ✅ | ✅ |
| One of several simultaneous registrations wins, the others get `Duplicate…` | ✅ | ✅ | ✅ |
| One of several simultaneous links of an external login wins | ✅ | ✅ | ✅ |
| Password sign-in | ✅ | ✅ | ✅ |
| Create role | ✅ | ✅ | ✅ |
| Role names are unique and found whatever their case | ✅ | ✅ | ✅ |
| `UserAccountManager::find_by_email` with raw email | ❌ by design: expects a normalized one | ❌ same | ❌ same |
| `set_token` replaces a value, also in parallel | ✅ | ✅ | ✅ |
| Every `Repository` method on composite keys | ✅ | ✅ | ✅ |
| `String` IDs | ✅ | ✅ | ✅ |
| `Uuid` as ID | Does not compile | Does not compile | Does not compile |
| An ID type of the host, stored as text | ✅ | ✅ | ✅ |
| `bulk_upsert` by ID, name, email or composite key | ✅ | ✅ | ✅ |
| `bulk_upsert` that collides through another unique key | ✅ refused | ✅ refused | ✅ refused |
| `bulk_upsert` with the same key twice in a batch | ✅ refused | ✅ refused | ✅ refused |
| Upgrade of existing roles and logins | ✅ | ✅ | ✅ |
| Covered by CI at run time | ✅ | ✅ | ✅ |

## Findings

### DB-1: PostgreSQL could not store users (fixed, was critical)

`lockout_end` was bound as text into a `TIMESTAMPTZ` column, so PostgreSQL rejected every insert and update on `user_accounts`, even with `NULL`. The column is now `BIGINT` on all backends.

### DB-2: MySQL lockout failed instead of locking (fixed, was critical)

`access_failed` wrote Unix seconds as a string into `DATETIME(6)`, which MySQL rejected, so accounts never locked. Same fix as DB-1.

The `20261225…` migrations convert existing values. Fractions of a second are rounded down. SQLite text that is neither digits nor a date it can read becomes `NULL`; the old code did not treat such values as a lockout either.

**Stop instances running the old code before upgrading**: see [upgrading.md](upgrading.md).

### DB-3: Generic methods were wrong for composite keys (fixed, was high)

**Cause:** the generic store knew only one key column, `ID_COLUMN = "id"`. `user_roles`, `user_logins` and `user_tokens` have none, so `find_by_id`, `update`, `delete`, `bulk_*` and `find_page` failed on every backend. `Entity::id()` returned the user ID for these types, so pointing `ID_COLUMN` at `user_id` would have made `delete` remove **all** rows of a user.

**Fix:** `SqlEntity::KEY_COLUMNS` lists the whole key, and `Entity::Id` holds all of it: `UserRoleKey`, `UserLoginKey` and `UserTokenKey`. Passing a user ID alone no longer compiles. Every condition is built by `push_key`, which fails unless there is one value per column, because a shorter condition would match more rows. `Repository::exists` is new. Updating a `UserRole`, which has only key columns, changes nothing.

SQLite once made this worse. It reads an unknown name in double quotes as a string, so `delete("id")` compared `'id' = 'id'` and removed every row. SQLite identifiers are quoted with backticks for that reason.

### DB-4: `set_token` could not replace a token (fixed, was high)

**Cause:** it was a plain insert, so a second call for the same user, provider and name violated the primary key.

**Fix:** one upsert statement on the primary key, which changes only `value`. The key contains the user, so another user's token cannot be reached. Of simultaneous calls one value wins, and none fails. MySQL can end a deadlock with a simultaneous removal by aborting the call, so `set_token` runs again in that case, up to ten times.

### DB-5: Role names were not normalized (fixed, was high)

**Cause:** nothing filled `normalized_name`, and lookup used `name`. The unique index allows repeated `NULL`s, so "Admin" and "admin" could both be created on every backend.

**Fix:** `RoleManager` sets `normalized_name` whenever it saves, whatever the caller put there, and looks up by it. `Principal::has_role` and `Policy::role` compare by the same rule. `find_role_names` leaves out roles whose `normalized_name` does not belong to their name: the unique index has not checked those, so they grant nothing. The migration fills in ASCII names and stops if two roles clash. See [upgrading.md](upgrading.md#roles).

### DB-6: MySQL upsert could overwrite another user (fixed, was high)

**Cause:** `ON DUPLICATE KEY UPDATE` has no conflict target and reacts to any unique key. An upsert by ID or email, whose user name matched another user, replaced that user's email and password hash. Registration was never affected: it uses a plain `INSERT`.

**Fix:** on MySQL the first assignment compares the conflict columns of the row found with those of the new one, and provokes an error if they differ. The statement and its batch then change nothing, and the caller gets a unique violation, as on the other databases. `conflict_columns` must be the primary key or one of `SqlEntity::UNIQUE_KEYS`, because MySQL accepts any column. The returned count is the number of entities given, on every backend.

`VALUES(col)` in this position is deprecated in MySQL 8 but still works, and MariaDB has no alternative.

### DB-7: UUID IDs worked only on SQLite (fixed, was medium)

**Cause:** `Uuid` implemented `IdentityId`, but SQLx sends it as binary or native `uuid`, and the ID columns are text. It compiled, and failed at run time on PostgreSQL and MySQL. On SQLite it stored 16-byte blobs, which no text ID and no host table would match.

**Fix:** `Uuid` is no `IdentityId` any more, so the compiler refuses it. An [ID type of the host](../README.md#extending) that stores UUIDs as text works on all three: `limits::an_id_type_of_the_host_works_when_stored_as_text`.

### DB-8: Unique violations were not translated (fixed, was medium)

**Cause:** the check for duplicates and the insert are two statements. A registration in between made the insert fail with `IdentityError::Store` (500).

**Fix:** when `create` or `update` fails, `IdentityManager` looks for another user with the name or email address, and returns `DuplicateUserName` or `DuplicateEmail` (409) if there is one. This works with any store and reads no error text. It costs up to two queries, only after a failure. With `require_unique_email = false` the index still applies, and the answer is the same `DuplicateEmail`.

### DB-9: `user_roles.role_id` had no index of its own (fixed, was low)

`get_users_in_role` and the cascade from `roles` scanned the table on SQLite and PostgreSQL. MySQL creates an index for the foreign key itself. See [performance](#performance).

### DB-10: MySQL ignored case and accents when matching (fixed, was high)

**Cause:** the default collation is `utf8mb4_0900_ai_ci`, also for the primary key of `user_logins`. After storing external login key `aBc`, `find_by_login` with `abc` returned that user, which can sign in the wrong person, and nobody else could link `ABC`. `JOSE@X.CO` found `JOSÉ@X.CO`.

**Fix:** `utf8mb4_0900_bin` for the columns in [Text comparison](#text-comparison). The two databases that were already exact did not change. IDs are a separate matter: DB-17.

### DB-11: A failed migration blocked other instances (fixed, was high)

SQLx releases its migration lock only on success, so on PostgreSQL and MySQL the failed connection went back to the pool still holding it. `migrate()` now closes that connection, which also covers a cancelled call.

### DB-12: A failed MySQL migration needs manual repair (documented, was high)

MySQL cannot roll back DDL, so a migration that stops part-way has to be repaired by hand. `migrate()` now returns `MigrationError::PartiallyApplied`, which names the right table, and new MySQL migrations hold one statement each. See [the repair steps](#repairing-a-partial-mysql-migration).

### DB-13: Upsert on normalized columns failed (fixed, was medium)

The unique indexes on PostgreSQL, and the one on `roles` in SQLite, were partial (`WHERE ... IS NOT NULL`), so `ON CONFLICT` could not use them. They are full now. Repeated `NULL`s are still allowed.

### DB-14: Concurrent SQLite migrations sometimes failed (fixed, was medium)

SQLx has no migration lock for SQLite. When a migration is pending, `migrate()` takes the write lock with `BEGIN IMMEDIATE` and reads the history again before applying anything, so other callers wait up to the connection's `busy_timeout` (5 seconds by default in SQLx).

When nothing is pending it only reads, so a restart does not depend on other writers. That needs no lock: SQLite commits each migration together with its record, and records are never removed, so "all recorded" cannot become untrue. Any other answer, including a changed checksum or a read error, goes through the lock.

### DB-15: Exported migrations conflict with `migrate()` (documented, was medium)

Exported files run by the host's own migrator are recorded in the host's history table, so a later `migrate()` tries to apply them again and fails. Use one or the other. `export_migrations` now writes every migration.

### DB-16: Limits differed between backends (fixed, was medium)

**Cause:** the crate left limits to the database. MySQL refused text over 256 characters, which the others stored. Batches were split by the number of parameters only: one of 72 MB broke the connection to MySQL, whose packets hold 64 MB. A key given twice in an upsert was an error on PostgreSQL, and the last one won on the others. PostgreSQL refuses null characters, the others stored them.

**Fix:** [one set of limits](#longest-values), at most 200 rows for each statement, and a batch with a repeated key is refused as a whole, with nothing changed. Tests: `tests/contract/limits.rs`.

**What is left:**

- An upsert by email or name whose new row carries the ID of a third user fails on MySQL. The others update the row they found and ignore that ID. No other row changes on any of them.
- On MySQL and PostgreSQL, two simultaneous batches that touch the same rows in a different order can deadlock. The database ends one of them with an error, and it changed nothing: sort batches, or try again.

### DB-17: MySQL ignored case and accents in IDs (fixed, was low)

**Cause:** ID columns had the default collation, so on MySQL `find_by_id("01abc…")` found `01ABC…`. Generated IDs never differ only in case, but IDs that the host chooses can: two of them could not both exist, an upsert by ID replaced the other row, and a check in Rust (`if id == protected { deny }`) was stricter than the query after it.

**Fix:** every ID column of the crate is `utf8mb4_0900_bin`. This is written into the first migrations, because nothing has been released. MySQL cannot change these columns while foreign keys use them, and the crate cannot drop those of host tables. Test: `limits::ids_match_exactly`.

**An existing MySQL database is refused by `migrate()`, and nothing in it changes.** [How to move its data](upgrading.md#ids-on-mysql).

### DB-18: On MySQL, a cancelled request left its transaction open (fixed, was high)

**Cause:** Axum drops the handler when a client hangs up, at whatever it is waiting for. `sqlx-mysql` 0.9.1 notes a transaction only after the answer to `BEGIN`. If the future was dropped before that, nobody ended the transaction, and the pool gave the connection to the next request. That one accepted revoked sessions, lost writes that were reported as stored, and held locks. A second defect of the driver was hidden behind it: when a transaction was given up while a statement was being prepared, the pool waited for that connection forever.

**Fix:** every transaction of the stores starts with `TransactionConnection` (`src/infra/stores/transaction.rs`). On MySQL it closes the connection unless the transaction was committed, or undone while no statement was running, and the server undoes the rest. So a request that is given up, or a database error inside a transaction, costs a new connection. A refused change does not, and nothing costs an extra round trip.

PostgreSQL and SQLite end such a transaction by themselves. `tests/contract/cancellation.rs` gives up every kind of change at each point where it waits, on all three, and `tests/mysql.rs` lets a lock time out inside a transaction.

**Your own transactions and statements on a MySQL pool have the same problems**, and the next user of the connection may be this crate. The crate cannot guard them, because the pool is yours. Set it up like this. It costs one round trip each time a connection goes back, after the answer to the request:

```rust
MySqlPoolOptions::new().after_release(|connection, _| {
    Box::pin(async move {
        let undo = sqlx::raw_sql("ROLLBACK").execute(connection);
        let undone = tokio::time::timeout(Duration::from_secs(1), undo).await;
        Ok(matches!(undone, Ok(Ok(_)))) // anything else closes the connection
    })
})
```

For a transaction, it also helps to run it in a task of its own (`tokio::spawn`), which goes on when the request ends.

**On every database:** if you give up starting a transaction *inside* another one (`tx.begin()` in a `select!` or `timeout`), SQLx can undo the outer one, and what you do with it afterwards is stored at once, without a commit. Drop the outer transaction as well.

### DB-19: MySQL could lose the connection of a request that was given up (fixed, was medium)

**Cause:** the second defect above, outside a transaction. If a request was given up while its statement was being prepared, and only part of the answer had arrived, the pool waited for that connection forever, and had one less for everybody else. No account was needed, because looking up an unknown session or user was enough.

It needs an answer that arrives in pieces: seen with pieces of 1,400 bytes, the size of a network packet, without TLS. With TLS, the driver sees the whole answer or nothing, and it did not happen. Each connection prepares a statement only the first time.

**Fix:** the stores run every single statement with `execute_on`, `fetch_all_on` and the like, in `src/infra/stores/transaction.rs`. On MySQL they close the connection of a statement that did not come to an end. An error of the database, such as a name that is taken, does not cost the connection. The number of statements is the same. A test reads the source, and fails if something runs directly on the pool, or takes a connection or starts a transaction without `TransactionConnection`. Only `migrate` may.

**The price:** on MySQL, a client that hangs up during a statement costs a new connection. With 500 requests a second given up at random moments, 5% of other session checks took over 6 ms instead of 2 ms, and the median stayed the same. With 2,000 a second a pool of ten was overrun, and it was before this change too, because SQLx itself drops a connection that is given up while it is being opened or tested. Limit requests before they reach the application.

**Your own statements** on the same pool still have the defect, and need the pool setting from DB-18, or TLS to the server (`ssl-mode=REQUIRED`).

## Performance

Median times in milliseconds before and after the fixes to DB-3 to DB-13. 20,000 users, 200 roles, 100,000 role memberships; release build, databases on the same laptop. Five runs of each version in turn, three on MySQL. Compare the columns, not the databases: SQLite ran in memory, and the others in a small virtual machine.

| Operation | SQLite | PostgreSQL | MySQL | Why |
| --- | --- | --- | --- | --- |
| Find a user by ID, a login, a role | no change (0.02) | no change (0.8) | no change (0.8) | |
| Users in a role (500) | 5.8 → **1.1** | 6.4 → **1.6** | no change (1.3) | Index on `role_id` (DB-9) |
| Delete a role with 500 members | 16.6 → **7.5** | 7.0 → **2.1** | 9.6 → 7.9 | Same |
| `set_token`, new | no change (0.04) | no change (0.8) | no change (1.3) | |
| Upsert 4,000 users | no change (26) | no change (110) | no change (200) | |
| Delete 20,000 users by ID | 255 → **299** | 447 → **608** | 1,056 → **1,457** | Keys are named with `OR`, 500 per statement, so that composite keys work |

- Adding a role membership now also writes the index on SQLite and PostgreSQL.
- `find_role_names` reads one more column and normalizes each name. `has_role` normalizes the names again on each call.
- A failed `create` or `update` costs up to two more queries, to name the duplicate. A successful one costs nothing extra.

**Upgrade time on MySQL:** the new files took 2.7 seconds (when the last two were still one) with 100,000 users and as many logins. The table rebuilds account for nearly all of it, and block writes to the table meanwhile.

## Changing the schema

1. Edit or add the migration in all three directories. After the first release, never edit a migration: an edited one fails its checksum in every existing database.
2. Update the entity, `COLUMNS` and `bind_columns` together.
3. On MySQL, give every text column that the crate compares `CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin`. A new unique key also belongs in `SqlEntity::UNIQUE_KEYS`.
4. For MySQL, put one statement in each file, because it cannot roll back DDL. `export_migrations` picks up new files by itself.
5. Add the behaviour to `tests/contract`, and an upgrade test that starts from the old schema with data in it.
6. Test a create, read, update and delete on each backend, not only the migration.

## Repairing a partial MySQL migration

`migrate()` returns `PartiallyApplied { version }` when an earlier attempt stopped part-way.

1. Stop every instance that calls `migrate()`, and back up the database.
2. Open the file in `migrations/mysql` whose name starts with that version, and compare it with the schema.
3. For a file with one statement, the change is either there or not:
   - **There:** record it as done.

     ```sql
     UPDATE _sqlx_identity_migrations SET success = TRUE WHERE success = FALSE;
     ```

   - **Not there:** delete the marker, so that it runs again.

     ```sql
     DELETE FROM _sqlx_identity_migrations WHERE success = FALSE;
     ```

   For `20260101000000`, which holds many statements: drop the identity tables it created, then delete the marker. Do this **only** if this was the first installation and they are empty.
4. Call `migrate()` again.

Never add a missing column by hand to make a migration pass. An empty `lockout_end_epoch` would replace the real `lockout_end` and unlock every account.
