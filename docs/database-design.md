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
```

| Table | Primary key | Other indexes |
| --- | --- | --- |
| `user_accounts` | `id` | Unique `normalized_user_name`, unique `normalized_email` |
| `roles` | `id` | Unique `normalized_name` |
| `user_roles` | `user_id`, `role_id` | `role_id` |
| `user_claims` | `id` | `user_id` |
| `user_logins` | `login_provider`, `provider_key` | `user_id` |
| `user_tokens` | `user_id`, `login_provider`, `name` | None |
| `security_tokens` | `token_hash` | `user_id`, `expires_at`, `idle_expires_at`, unique `session_id` |

No unique index has a `WHERE` clause. Each allows any number of `NULL`s, so users without an email address do not collide.

All child tables cascade when the user or role is deleted. There is no role-claims table.

`security_tokens` holds password reset tokens and sessions, as hashes. It has no entity: `SecurityTokenStore` reads and writes it in statements that also check the user, and `SessionStore` those for sessions. See [SEC-2](security-model.md).

These columns are used by sessions only:

| Column | Meaning. `NULL` in every session from before it existed |
| --- | --- |
| `session_id` | Identifies the session. It is no credential, and stays when the token changes |
| `authenticated_at`, `auth_methods` | When and how the user last proved who they are, such as `pwd mfa`. `NULL` means not known |
| `idle_expires_at` | When the session ends without use. `NULL` means no such limit |
| `last_used_at` | Written together with the idle limit, so it can be a tenth of that limit old |
| `attempts` | Passwords tried inside the session. Never `NULL` |

## Column types

| Rust type | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| ID (`TId`) | `TEXT` | `TEXT` | `VARCHAR(36)` |
| `Option<String>` text | `TEXT` | `TEXT` | `VARCHAR(256)`; `TEXT` for `password_hash`, claim and token values |
| `lockout_end`, `auto_lockout_end`: `Option<i64>`, seconds since the Unix epoch | `INTEGER`, checked | `BIGINT` | `BIGINT` |
| `created_at`, `expires_at` and the other times in `security_tokens`: `i64`, seconds since the Unix epoch | `INTEGER` | `BIGINT` | `BIGINT` |
| `bool` | `BOOLEAN` | `BOOLEAN` | `TINYINT(1)` |
| `i32` | `INTEGER` | `INTEGER` | `INTEGER` |

## Text comparison

| | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| Normalized names and emails, external login keys, token names, stamps, token hashes, session IDs | Exact | Exact | Exact (`utf8mb4_0900_bin`) |
| `id`, `user_id`, `role_id` | Exact | Exact | **Ignores case and accents** (DB-17) |
| Display names, claims | Exact | Exact | Ignores case and accents; the crate never compares them in SQL |

`utf8mb4_0900_bin` also keeps trailing spaces apart, which the older `utf8mb4_bin` does not.

What counts as the same name is decided in Rust, before the database sees it:

| Value | Rule |
| --- | --- |
| User name, email address, role name | Trim ASCII whitespace, compose characters (Unicode NFC), upper case. A character that would become ASCII, such as `ı`, `ß` or the Kelvin sign, stays as it is, so `admın` is not `admin`. For roles this is public as `normalize_role_name` |
| External login provider and key, token provider and name, claims | None. Only the same characters match, because only the provider knows what its keys mean |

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
| IDs match exactly | ✅ | ✅ | ❌ DB-17 |
| One of several simultaneous registrations wins, the others get `Duplicate…` | ✅ | ✅ | ✅ |
| One of several simultaneous links of an external login wins | ✅ | ✅ | ✅ |
| Password sign-in | ✅ | ✅ | ✅ |
| Create role | ✅ | ✅ | ✅ |
| Role names are unique and found whatever their case | ✅ | ✅ | ✅ |
| `UserAccountManager::find_by_email` with raw email | ❌ by design: expects a normalized one | ❌ same | ❌ same |
| `set_token` replaces a value, also in parallel | ✅ | ✅ | ✅ |
| Every `Repository` method on composite keys | ✅ | ✅ | ✅ |
| `String` IDs | ✅ | ✅ | ✅ |
| `Uuid` IDs | ⚠️ stored as 16-byte blobs in a `TEXT` column | ❌ | ❌ |
| `bulk_upsert` by ID, name, email or composite key | ✅ | ✅ | ✅ |
| `bulk_upsert` that collides through another unique key | ✅ refused | ✅ refused | ✅ refused |
| `bulk_upsert` with the same key twice in a batch | ⚠️ the last one wins | ⚠️ error (DB-16) | ⚠️ the last one wins |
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

### DB-7: UUID IDs work only on SQLite (medium, live)

SQLx sends UUIDs as binary or native `uuid`; the ID columns are text. `Uuid` still implements `IdentityId`, so the mismatch compiles and fails at run time.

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

### DB-16: Limits differ between backends (medium, live)

- MySQL rejects names and keys over 256 characters, which the others accept.
- Bulk inserts are split by parameter count only, so large rows can exceed MySQL's packet limit.
- PostgreSQL rejects an upsert batch that contains the same key twice. On the others the last one wins.
- An upsert by email or name whose new row carries the ID of a third user fails on MySQL. The others update the row they found and ignore that ID. No other row changes on any of them.
- On MySQL and PostgreSQL, two simultaneous batches that touch the same rows in a different order can deadlock. The database ends one of them with an error, and it changed nothing: sort batches, or try again.

### DB-17: MySQL ignores case and accents in IDs (low, live)

`id`, `user_id` and `role_id` keep the default collation, so on MySQL `find_by_id("01abc…")` finds `01ABC…`. Generated IDs are upper case and never differ only in case. It matters in two cases:

- **You choose your own `String` IDs.** Two that differ only in case cannot both exist, and an upsert by ID replaces the existing row.
- **You compare an ID in Rust and then use it in a query.** `if id == protected { deny }` is exact, the query after it is not. Compare the ID of the row you loaded.

**Not changed on purpose:** MySQL refuses to change these columns while foreign keys use them. The crate could drop and re-create its own, but not those of the host's tables, so the upgrade would fail there. This needs a decision: D7 in the [roadmap](implementation-roadmap.md#decisions-needed).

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

1. Edit or add the migration in all three directories. The crate is unpublished, but databases may already exist from the Git version: an edited migration fails its checksum there, so prefer a new file.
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
