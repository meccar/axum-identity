# Upgrading an existing database

For databases created before the `20261225…` migrations, that is, by commit `6e110b8` or earlier. The results below come from running the old and new code against the same databases on SQLite, PostgreSQL 17 and MySQL 8.4.

**Stop every instance of the old version before migrating, and do not start one again afterwards.** Rolling deployments are not supported for this upgrade.

## What changes in the schema

| Version | Change |
| --- | --- |
| `20261225000000` to `…02` | `lockout_end` becomes seconds since the Unix epoch (`BIGINT`, or `INTEGER` on SQLite). MySQL needs three files |
| `20261225000100` | New nullable column `auto_lockout_end` |
| `20261225000200` | New table `security_tokens`. Existing tables do not change |

Existing `lockout_end` values keep their meaning: they become administrator lockouts. The old schema cannot tell the two kinds apart, and treating all of them this way never lifts a restriction. Automatic ones still end at their original time.

## Steps

1. **Check** for values that need a decision:

   ```sql
   SELECT id, lockout_end, lockout_enabled FROM user_accounts WHERE lockout_end IS NOT NULL;
   ```

   - The old code ignored a lockout on a user with `lockout_enabled = FALSE`. It will now apply. Clear it first if you do not want that.
   - On SQLite, text that is neither digits nor a date SQLite understands becomes `NULL`. The old code did not treat it as a lockout either.
2. **Stop** every instance, and anything else that writes to these tables.
3. **Back up**, then check that the backup can be restored:

   | Database | Command |
   | --- | --- |
   | SQLite | `sqlite3 identity.db "VACUUM INTO 'identity-backup.db'"`. Copying the file alone can miss data in the `-wal` file |
   | PostgreSQL | `pg_dump --format=custom --file=identity.dump DATABASE` |
   | MySQL | `mysqldump --single-transaction --result-file=identity.sql DATABASE` |

4. **Migrate** by starting one instance of the new version, or calling `migrate(&pool)`. If you use exported files, run `export_migrations` again and apply the new ones with your own migrator.
5. **Turn lockout on for existing users.** Only new users get it automatically, and the old default was off:

   ```sql
   UPDATE user_accounts SET lockout_enabled = TRUE;
   ```

   Leave out accounts you exempt on purpose, such as service accounts.
6. **Verify** a sign-in, then start the other instances.

The account that migrates needs permission to change tables, and on MySQL to create them.

## If a migration fails

| Database | Result |
| --- | --- |
| SQLite, PostgreSQL | The failed migration is rolled back. Fix the cause and run `migrate` again |
| MySQL | DDL cannot be rolled back. `migrate` returns `PartiallyApplied`; follow [the repair steps](database-design.md#repairing-a-partial-mysql-migration) |

## Going back

There are no down migrations. Stop every instance, restore the backup, and start the old version. Changes made since the backup are lost.

## Mixed versions

### Old code on the new schema

It starts normally, because its `migrate` ignores migrations it does not know. Nothing warns you.

| Action by the old code | SQLite and MySQL | PostgreSQL |
| --- | --- | --- |
| Create or change a user | Works | Fails, as it did before |
| Sign in a user who is not locked | Works | Fails, because it has to save the user |
| Read a user whose `lockout_end` is set | Fails with a decoding error, usually an HTTP 500 | Same |
| Save a copy loaded before an administrator locked the user | **Removes the administrator's lockout** | Fails |
| Lock a user after failures | Writes `lockout_end`, so the new code treats it as an administrator's lockout until it ends | Fails |

It also ignores `concurrency_stamp`, so while one old instance runs, SEC-5 is open for every user. **It still accepts the security stamp as a password reset token** (SEC-2), whatever the new instances do.

### New code on the old schema

Every operation on users fails with "no such column" until `migrate` has run. No sign-in is accepted.

## Changes in behaviour

Code that compiles unchanged can still behave differently:

- A stale save returns `ConcurrencyFailure`, and saving a deleted user returns `UserNotFound`. Both used to return `Ok`. Load the user again and repeat the change.
- `IdentityManager::update` no longer writes `access_failed_count` or `lockout_end`. Use `access_failed`, `reset_access_failed_count` and `set_lockout_end`.
- `change_password` works during an automatic lockout.
- `reset_access_failed_count` no longer lifts an administrator's lockout. `set_lockout_end(None)` lifts every lockout.
- `lockout_end` applies even when lockout is off for the user or in the options.
- With two-factor on, a correct password no longer clears the failure count. Call `reset_access_failed_count` after the second step.
- `create` sets `lockout_enabled = true` unless `lockout.allowed_for_new_users` is false.
- `sign_in` reads the user from the database, and returns `SecurityStampMismatch` or `UserNotFound` for a stale copy.
- `reset_password` accepts only tokens from `generate_password_reset_token`. Links sent before the upgrade, which carried the security stamp, stop working.
- `set_email` and `set_two_factor_enabled` rotate the security stamp, which signs the user out everywhere. Start a new session if the user should stay signed in.
- `IdentityManager::update` does the same if the email address or two-factor setting differs from the stored one. It refuses a different `password_hash` with `ConcurrencyFailure`, unless `security_stamp` is new too: use `set_password`, or set both to import a hash. It also validates a new name or address, and marks a new address unconfirmed, so set `email_confirmed` with `confirm_email` afterwards. It reads the user first, which costs one query.
- `set_lockout_end(Some(_))` ends all sessions, and copies of the user loaded earlier can no longer be saved. A custom `UserAccountStore` receives both new stamps there and has to write them.
- Email addresses with spaces, line breaks or control characters are rejected. Stored ones stay.

## Code that no longer compiles

| Error | Do this |
| --- | --- |
| `UserAccount` or `UserToken` is not `Serialize` | Return `UserProfile::from(&user)`, or a type of your own |
| `UserAccount` or `UserToken` is not `Deserialize` | Accept a type with only the fields the caller may set. A cache or export needs its own type, stored as carefully as the database |
| `reset_password` not found, in code generic over `TIdentityManager`, or a mock that implements it | Use `IdentityManager`, or bound the store with `SecurityTokenStore` |
| `SecurityTokenStore` is not implemented for a custom user store | Implement it to use password reset and sessions. The rest works without |

A user without a security stamp, such as an imported one, cannot get a session or a reset token. Call `update_security_stamp` once for each.
