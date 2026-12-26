# Upgrading an existing database

For databases created before the `20261225…` migrations, that is, by commit `6e110b8` or earlier. The results below come from running the old and new code against the same databases on SQLite, PostgreSQL 17 and MySQL 8.4.

**Stop every instance of the old version before migrating, and do not start one again afterwards.** Rolling deployments are not supported for this upgrade.

## What changes in the schema

| Version | Change |
| --- | --- |
| `20261225000000` to `…02` | `lockout_end` becomes seconds since the Unix epoch (`BIGINT`, or `INTEGER` on SQLite). MySQL needs three files |
| `20261225000100` | New nullable column `auto_lockout_end` |
| `20261225000200` | New table `security_tokens`. Existing tables do not change |
| `20261225000300`, on MySQL to `…06` | `roles.normalized_name` is filled in. Unique indexes without a `WHERE` clause and an index on `user_roles.role_id` (SQLite, PostgreSQL). Exact comparison of names, emails, login keys, token names, stamps and token hashes (MySQL) |
| `20261225000400` | New columns in `security_tokens` with details of a session, a unique index on `session_id` and an index on `idle_expires_at`. Existing sessions and reset tokens keep working |

On MySQL, `…00` to `…04` rebuild `user_logins`, `user_tokens`, `user_accounts`, `security_tokens` and `roles`. Writes to a table wait until its rebuild ends.

Existing `lockout_end` values keep their meaning: they become administrator lockouts. The old schema cannot tell the two kinds apart, and treating all of them this way never lifts a restriction. Automatic ones still end at their original time.

## Roles

`Admin` and `admin` used to be two roles and are now one. The upgrade needs an answer from you in two cases.

**Two roles clash.** The migration stops, and nothing is merged for you. Find them first:

```sql
SELECT UPPER(TRIM(name)), COUNT(*) FROM roles GROUP BY UPPER(TRIM(name)) HAVING COUNT(*) > 1;
```

Rename one, or move its members to the other and delete it. Check who has each: **after the upgrade, a policy for `admin` also lets in members of a role called `Admin`.**

**A name has other than ASCII characters.** SQL cannot normalize it like the crate does, so `normalized_name` stays empty and **the role grants nothing** until you save it once. A name with a Kelvin sign (`K`, not the letter K) needs the same, because the rule for it has changed. **Do that before you start the application:** code that creates missing roles would not find it, and create a second one. Look at the names first: one that only looks like `admin` should not exist. An error means that another role has the name:

```rust,ignore
let mut names = Vec::new();
for page in 1.. {
    let page = roles.store().find_page(&PageRequest::new(page, 100)).await?;
    if page.items.is_empty() { break; }
    names.extend(page.items);
}
let outdated = |role: &&Role<String>| {
    role.normalized_name != role.name.as_deref().map(normalize_role_name)
};
for role in names.iter().filter(outdated) {
    roles.update(role).await?;
}
```

Roles that you insert with SQL need `normalized_name` too, as `normalize_role_name` returns it.

## Names and email addresses

`mıke@x.com` used to find `mike@x.com`, because `ı` became `I`. A letter outside ASCII now never becomes an ASCII one, for user names too, and characters that can be written in two ways, such as `é`, have one form.

The stored values were made by the old rule. **Until you compute them again, users whose name or address has such letters are not found**, and nobody else is found in their place. Users with only ASCII characters are not affected. Run this once, after `migrate` and before the application starts. Nothing else may change users meanwhile:

```rust,ignore
let result = identity_manager.renormalize_users().await?;
for id in &result.collisions {
    // Another user has the same name or address by the new rule. Decide which one keeps it, change
    // the other with `set_email` or `set_user_name`, and run this again.
}
```

**If strangers can register first, one of them can take such an address by the new rule**, and later lookups find that account instead of the original. If a collision is reported, the older account is usually the rightful one.

It signs nobody out, and running it again does no harm. SQL cannot do this, because the databases disagree on upper case.

## New rules for passwords

The defaults have changed: at least 15 and at most 128 characters, at least 5 different ones, and no kinds of characters demanded. [Why](security-model.md#sec-8-password-policy-gaps-fixed). They apply to new passwords only, so **every existing password keeps working**. Change the hint on your registration page, or keep the old rules:

```rust
let mut options = axum_identity::IdentityOptions::default();
options.password.required_length = 8;
options.password.required_unique_chars = 1;
options.password.require_digit = true;
options.password.require_lowercase = true;
options.password.require_uppercase = true;
options.password.require_non_alphanumeric = true;
```

Options that you read from a file keep the values in it. `max_length` is new, so it is 128 unless you add it. Length counts characters, not bytes.

With `BcryptPasswordHasher`, new passwords of more than 72 bytes, or with a zero byte, are refused.

## Confirmed addresses

Flags that are already set stay set, although nothing in the crate has ever checked them. If your application called `confirm_email` without a proof of its own, decide whether to trust them. This asks everyone again:

```sql
UPDATE user_accounts SET email_confirmed = FALSE, phone_number_confirmed = FALSE;
```

No migration is needed for the new tokens.

## Steps

1. **Check** for values that need a decision:

   ```sql
   SELECT id, lockout_end, lockout_enabled FROM user_accounts WHERE lockout_end IS NOT NULL;
   ```

   - The old code ignored a lockout on a user with `lockout_enabled = FALSE`. It will now apply. Clear it first if you do not want that.
   - On SQLite, text that is neither digits nor a date SQLite understands becomes `NULL`. The old code did not treat it as a lockout either.
   Look for [roles that clash](#roles) as well. If you ever wrote users to a MySQL database without `IdentityManager`, also look for values it would not find any more. Correct them, or someone else can register the name:

   ```sql
   SELECT id, user_name, email FROM user_accounts
   WHERE BINARY normalized_user_name <> BINARY UPPER(TRIM(user_name))
      OR BINARY normalized_email <> BINARY UPPER(TRIM(email));
   ```

   Names with `ß` and similar letters can appear here although they are right.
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
6. **Compute names and addresses again** with [`renormalize_users`](#names-and-email-addresses).
7. **Verify** a sign-in, then start the other instances. Set `token.session_idle_secs` only once no older version runs: older ones neither check nor extend the limit.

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
- `set_email` and `set_two_factor_enabled` rotate the security stamp, which signs the user out everywhere. Start a new session if the user should stay signed in. **`set_user_name` and `set_phone_number` do the same.** A new phone number is unconfirmed.
- `IdentityManager::update` does the same if the user name, email address, phone number or two-factor setting differs from the stored one. It refuses a different `password_hash` with `ConcurrencyFailure`, unless `security_stamp` is new too: use `set_password`, or set both to import a hash. It also validates a new name or address, and marks a new address or number unconfirmed. **`update` and `create` answer `NotAllowed` if they are asked to set `email_confirmed` or `phone_number_confirmed`.** For an import, call `confirm_email_without_proof` afterwards. It reads the user first, which costs one query.
- `set_lockout_end(Some(_))` ends all sessions, and copies of the user loaded earlier can no longer be saved. A custom `UserAccountStore` receives both new stamps there and has to write them.
- `RoleManager` ignores case and surrounding spaces, and sets `normalized_name` itself. Creating `admin` next to `Admin` fails with a unique violation. `Policy::role` and `Principal::has_role` compare names the same way. Claims still match exactly.
- `RoleStore::find_by_name` expects a name that went through `normalize_role_name`. A custom role store has to look up `normalized_name`.
- On MySQL, external login keys, names, emails and token names match exactly. `find_by_login` with another case no longer finds the user, so pass on what the provider sent.
- `set_token` replaces an existing value instead of failing.
- A name or address taken during a registration gives `DuplicateUserName` or `DuplicateEmail`, not `Store`.
- `bulk_upsert` returns the number of entities given on every database. It refuses `conflict_columns` that are not a unique key, and fails instead of overwriting a row it finds through another one.
- **`authenticate` and `password_sign_in` no longer return `LockedOut`.** A locked account gives `InvalidCredentials`, like a wrong password. The compiler does not notice code that waits for `LockedOut`, so search for it. The reason is in `SignInAttempt::failure`: log it, but do not show it. `sign_in` still returns `LockedOut`.
- `NotAllowed` is returned only for the right password. Wrong passwords for an unconfirmed account give `InvalidCredentials`, are counted, and can lock it.
- A sign-in with an unknown name takes as long as any other, and can fail with the errors of the password hasher.
- A stored Argon2 hash with missing parts is an error in `verify_password`, `check_password` and `change_password`, not a wrong password. A sign-in treats every damaged hash as a wrong password, and sets `failure` to `DamagedHash`.
- An old hash is upgraded at sign-in also if the password no longer meets the policy.
- Passwords are hashed on Tokio's blocking threads, at most `hashing.max_concurrent` at a time. A custom hasher that depends on the async worker thread, for example on thread-local data, has to change. Create one manager and clone it: each new one has a limit of its own.
- `mıke@x.com` and `mike@x.com` are two addresses, and so are two names that differ like this. See [above](#names-and-email-addresses).
- When `hashing.max_waiting` passwords wait (256 by default), the next request fails at once with `IdentityError::Busy`, which Axum answers with 503 and `Retry-After`. It used to wait without end.
- `create` checks the password before it looks for duplicates. For a taken name *and* a bad password, the error is now about the password.
- `Argon2PasswordHasher::new` returns an error for [weak or excessive settings](security-model.md#sec-18-weak-or-ignored-hashing-settings-fixed), and `salt_len` takes effect. An application that unwraps the result does not start with such settings. Tests that used them to be fast need a hasher of their own.
- Lower Argon2 settings no longer replace stronger hashes at sign-in. After lowering them, the old hashes stay until the password changes.
- `BcryptPasswordHasher` rehashes only hashes with a lower cost.
- Email addresses with spaces, line breaks or control characters are rejected. Stored ones stay.

## Code that no longer compiles

| Error | Do this |
| --- | --- |
| `confirm_email` or `confirm_phone_number` takes one more argument, or is not found in code generic over `TIdentityManager` | Send a token from `generate_email_confirmation_token` and pass it on. If you have checked a proof of your own, call `confirm_email_without_proof`. Both need `IdentityManager` |
| `confirm_contact` is missing in a custom `SecurityTokenStore` | Implement it as its documentation says, in one transaction |
| `BcryptPasswordHasher` is not a value | `BcryptPasswordHasher::default()`, or `new(cost)` |
| Warning: `verify_password`, `hash_password` or `check_password` is deprecated | Use the `_async` method of `IdentityManager`. Without an async runtime, call the hasher itself, or allow the warning |
| `UserAccount` or `UserToken` is not `Serialize` | Return `UserProfile::from(&user)`, or a type of your own |
| `UserAccount` or `UserToken` is not `Deserialize` | Accept a type with only the fields the caller may set. A cache or export needs its own type, stored as carefully as the database |
| `reset_password` not found, in code generic over `TIdentityManager`, or a mock that implements it | Use `IdentityManager`, or bound the store with `SecurityTokenStore` |
| `expected UserLoginKey, found String`, or the same for roles and tokens | Pass the whole key to `find_by_id`, `delete` and `bulk_delete` |
| The password hasher may not live long enough | A `PasswordHasher` used in a manager has to be `'static`: let it own its data, or hold an `Arc` |
| `Entity::id` returns a reference | Return the ID itself: `self.id.clone()`. Callers drop the `*` or `.clone()` |
| `String` is not the `Entity::Id` of `UserRole`, `UserLogin` or `UserToken` | Custom stores for these take the key types |
| `SecurityTokenStore` is not implemented for a custom user store | Implement it to use password reset. The rest works without |
| `SessionStore` is not implemented for a custom user store | Implement it as well to use sessions |
| `remove_login` or `remove_claim` takes one more argument | Pass the ID of the user who must own it first, as in `remove_claim(&user_id, &claim_id)`. A custom store has to check it in the same statement |
| Non-exhaustive patterns in a `match` on `IdentityError` or `SignInResult` | Add a `_` arm. For `SignInResult`, let it refuse the sign-in |

A user without a security stamp, such as an imported one, cannot get a session or a reset token. Call `update_security_stamp` once for each.
