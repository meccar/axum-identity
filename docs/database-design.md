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
| `user_roles` | `user_id`, `role_id` | None; `get_users_in_role` filters on `role_id` alone |
| `user_claims` | `id` | `user_id` |
| `user_logins` | `login_provider`, `provider_key` | `user_id` |
| `user_tokens` | `user_id`, `login_provider`, `name` | None |
| `security_tokens` | `token_hash` | `user_id`, `expires_at` |

All child tables cascade when the user or role is deleted. There is no role-claims table.

`security_tokens` holds password reset tokens and sessions, as hashes. It has no entity: `SecurityTokenStore` reads and writes it in statements that also check the user. See [SEC-2](security-model.md).

## Column types

| Rust type | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| ID (`TId`) | `TEXT` | `TEXT` | `VARCHAR(36)` |
| `Option<String>` text | `TEXT` | `TEXT` | `VARCHAR(256)`; `TEXT` for `password_hash`, claim and token values |
| `lockout_end`, `auto_lockout_end`: `Option<i64>`, seconds since the Unix epoch | `INTEGER`, checked | `BIGINT` | `BIGINT` |
| `created_at`, `expires_at` in `security_tokens`: `i64`, seconds since the Unix epoch | `INTEGER` | `BIGINT` | `BIGINT` |
| `bool` | `BOOLEAN` | `BOOLEAN` | `TINYINT(1)` |
| `i32` | `INTEGER` | `INTEGER` | `INTEGER` |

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
| External logins, emails and IDs match exactly | ✅ | ✅ | ❌ DB-10 |
| Password sign-in | ✅ | ✅ | ✅ |
| Create role | ✅ | ✅ | ✅ |
| Role lookup ignores case | ❌ | ❌ | ✅ by default collation |
| `UserAccountManager::find_by_email` with raw email | ❌ | ❌ 🔍 | ✅ by default collation |
| `set_token`, first call | ✅ | ✅ | ✅ |
| `set_token`, second call for the same key | ❌ DB-4 | ❌ DB-4 | ❌ DB-4 |
| `find_by_id` on composite-key entities | ❌ DB-3 | ❌ DB-3 | ❌ DB-3 |
| `update` / `delete` on composite-key entities | ❌ SQL error | ❌ SQL error | ❌ SQL error |
| `find_page` on composite-key entities | ❌ SQL error | ❌ SQL error | ❌ SQL error |
| `String` IDs | ✅ | ✅ | ✅ |
| `Uuid` IDs | ⚠️ stored as 16-byte blobs in a `TEXT` column | ❌ | ❌ |
| `bulk_upsert` on users by ID | ✅ | ✅ | ⚠️ DB-6 |
| Upsert on a normalized column | ⚠️ users only (DB-13) | ❌ DB-13 | ❌ may overwrite another row (DB-6) |
| Covered by CI at run time | ✅ | ✅ | ✅ |

## Findings

### DB-1: PostgreSQL could not store users (fixed, was critical)

`lockout_end` was bound as text into a `TIMESTAMPTZ` column, so PostgreSQL rejected every insert and update on `user_accounts`, even with `NULL`. The column is now `BIGINT` on all backends.

### DB-2: MySQL lockout failed instead of locking (fixed, was critical)

`access_failed` wrote Unix seconds as a string into `DATETIME(6)`, which MySQL rejected, so accounts never locked. Same fix as DB-1.

The `20261225…` migrations convert existing values. Fractions of a second are rounded down. SQLite text that is neither digits nor a date it can read becomes `NULL`; the old code did not treat such values as a lockout either.

**Stop instances running the old code before upgrading**: see [upgrading.md](upgrading.md).

### DB-3: Generic by-id methods are wrong for composite keys (high, live)

`UserRole`, `UserLogin` and `UserToken` inherit `ID_COLUMN = "id"`, a column they do not have. `find_by_id`, `update`, `delete` and `find_page` return an SQL error on every backend.

SQLite used to be worse. It reads an unknown name in double quotes as a string, so `delete("id")` compared `'id' = 'id'` and removed **every** row. SQLite identifiers are now quoted with backticks, which have no such meaning. The same change was needed for upgrades: a connection opened before a migration did not know the new column and read its name as text.

`Entity::id()` returns `user_id` for these types, so simply setting `ID_COLUMN = "user_id"` would make `delete` remove **all** of a user's rows. The specialized methods (`remove_login`, `remove_from_role`, `remove_token`) are correct.

**Fix:** give composite-key entities a store without the by-id methods, or a composite ID type.

### DB-4: `set_token` cannot replace a token (high, live)

It is a plain insert, so a second call for the same user, provider and name violates the primary key. ASP.NET Core Identity replaces the value.

### DB-5: Role names are not normalized (high, live)

`Role::new` leaves `normalized_name` empty, `RoleManager` never fills it, and `RoleStore::find_by_name` queries `name`. "Admin" and "admin" can both be created on every backend, because unique indexes allow repeated `NULL`s.

### DB-6: MySQL upsert can overwrite another user (high, live)

- `ON DUPLICATE KEY UPDATE` reacts to any unique key. An upsert keyed on `normalized_email`, whose user name matched an existing user, replaced that user's email and password hash.
- A changed row counts as 2 in the returned total, an unchanged one as 1.
- `VALUES(col)` in this position is deprecated in MySQL 8.

### DB-7: UUID IDs work only on SQLite (medium, live)

SQLx sends UUIDs as binary or native `uuid`; the ID columns are text. `Uuid` still implements `IdentityId`, so the mismatch compiles and fails at run time.

### DB-8: Unique violations are not translated (medium, live)

A race between the duplicate check and the insert returns `IdentityError::Store` (500) instead of `DuplicateUserName` or `DuplicateEmail` (409). SQLx reports `is_unique_violation()` on all three backends, so one mapping should work. With `require_unique_email = false` the index still applies, so a second user with the same email gets the 500 every time.

### DB-9: `user_roles.role_id` has no index of its own (low, by reading)

`get_users_in_role` and the cascade from `roles` scan on SQLite and PostgreSQL. MySQL creates an index for the foreign key itself.

### DB-10: MySQL ignores case and accents when matching (high, live)

The default collation is `utf8mb4_0900_ai_ci`. After storing external login key `aBc`, `find_by_login` with `abc` returns that user, and a different user cannot add `ABC`. Where a provider's keys are case-sensitive, this can sign in the wrong person. `JOSE@X.CO` also finds `JOSÉ@X.CO`.

**Fix:** convert the tables to `utf8mb4_0900_bin`, after DB-5, because role lookup on MySQL currently relies on the loose matching.

### DB-11: A failed migration blocked other instances (fixed, was high)

SQLx releases its migration lock only on success, so on PostgreSQL and MySQL the failed connection went back to the pool still holding it. `migrate()` now closes that connection, which also covers a cancelled call.

### DB-12: A failed MySQL migration needs manual repair (documented, was high)

MySQL cannot roll back DDL, so a migration that stops part-way has to be repaired by hand. `migrate()` now returns `MigrationError::PartiallyApplied`, which names the right table, and new MySQL migrations hold one statement each. See [the repair steps](#repairing-a-partial-mysql-migration).

### DB-13: Upsert on normalized columns fails (medium, live)

The unique indexes on PostgreSQL, and the one on `roles` in SQLite, are partial (`WHERE ... IS NOT NULL`), so `ON CONFLICT` cannot use them. **Fix:** use full unique indexes; repeated `NULL`s are still allowed.

### DB-14: Concurrent SQLite migrations sometimes failed (fixed, was medium)

SQLx has no migration lock for SQLite. When a migration is pending, `migrate()` takes the write lock with `BEGIN IMMEDIATE` and reads the history again before applying anything, so other callers wait up to the connection's `busy_timeout` (5 seconds by default in SQLx).

When nothing is pending it only reads, so a restart does not depend on other writers. That needs no lock: SQLite commits each migration together with its record, and records are never removed, so "all recorded" cannot become untrue. Any other answer, including a changed checksum or a read error, goes through the lock.

### DB-15: Exported migrations conflict with `migrate()` (documented, was medium)

Exported files run by the host's own migrator are recorded in the host's history table, so a later `migrate()` tries to apply them again and fails. Use one or the other. `export_migrations` now writes every migration.

### DB-16: Limits differ between backends (medium, live)

- MySQL rejects names and keys over 256 characters, which the others accept.
- Bulk inserts are split by parameter count only, so large rows can exceed MySQL's packet limit.
- PostgreSQL rejects an upsert batch that contains the same key twice.

## Changing the schema

1. Edit or add the migration in all three directories. The crate is unpublished, but databases may already exist from the Git version: an edited migration fails its checksum there, so prefer a new file.
2. Update the entity, `COLUMNS` and `bind_columns` together.
3. For MySQL, put one statement in each file, because it cannot roll back DDL. `export_migrations` picks up new files by itself.
4. Add the behaviour to `tests/contract`, and an upgrade test that starts from the old schema with data in it.
5. Test a create, read, update and delete on each backend, not only the migration.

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
