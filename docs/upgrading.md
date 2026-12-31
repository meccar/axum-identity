# Upgrading an existing database

For databases created before the `20261225…` migrations, that is, by commit `6e110b8` or earlier. The results below come from running the old and new code against the same databases on SQLite, PostgreSQL 17 and MySQL 8.4.

**On MySQL, read [IDs on MySQL](#ids-on-mysql) first:** an existing database cannot be migrated in place.

**Stop every instance of the old version before migrating, and do not start one again afterwards.** Rolling deployments are not supported for this upgrade.

## What changes in the schema

| Version | Change |
| --- | --- |
| `20261225000000` to `…02` | `lockout_end` becomes seconds since the Unix epoch (`BIGINT`, or `INTEGER` on SQLite). MySQL needs three files |
| `20261225000100` | New nullable column `auto_lockout_end` |
| `20261225000200` | New table `security_tokens`. Existing tables do not change |
| `20261225000300`, on MySQL to `…06` | `roles.normalized_name` is filled in. Unique indexes without a `WHERE` clause and an index on `user_roles.role_id` (SQLite, PostgreSQL). Exact comparison of names, emails, login keys, token names, stamps and token hashes (MySQL) |
| `20261225000400` | New columns in `security_tokens` with details of a session, a unique index on `session_id` and an index on `idle_expires_at`. Existing sessions and reset tokens keep working |
| `20261226000100`, on MySQL also `…01` | New tables `user_totp` and `user_recovery_codes`. Existing tables do not change |
| `20261228000100`, MySQL only | The index on `session_id` is no longer unique, because it caused deadlocks between users. No data changes |

On MySQL, `…00` to `…04` rebuild `user_logins`, `user_tokens`, `user_accounts`, `security_tokens` and `roles`. Writes to a table wait until its rebuild ends.

Existing `lockout_end` values keep their meaning: they become administrator lockouts. The old schema cannot tell the two kinds apart, and treating all of them this way never lifts a restriction. Automatic ones still end at their original time.

## IDs on MySQL

IDs now [match exactly](database-design.md#db-17-mysql-ignored-case-and-accents-in-ids-fixed-was-low), which changed the first migration. On a database made before that, `migrate` returns "migration 20260101000000 was previously applied but has been modified" and changes nothing. SQLite and PostgreSQL are not affected.

Move the data to a new database. This was tried with MySQL 8.4, on a database that had every migration before this change:

1. Stop every instance, and back up.
2. Look for references that are spelled differently from the ID they mean. The old columns allowed that, the new ones do not. Repeat this for `user_claims`, `user_logins`, `user_tokens` and `security_tokens`, and for `role_id` with `roles`:

   ```sql
   UPDATE user_roles t JOIN user_accounts u ON u.id = t.user_id
   SET t.user_id = u.id WHERE BINARY t.user_id <> BINARY u.id;
   ```

3. Export the data without the schema, without the history of migrations, and without tables of your own:

   ```bash
   mysqldump --single-transaction --no-create-info --complete-insert --ignore-table=OLD._sqlx_identity_migrations --result-file=data.sql OLD
   ```

4. Create a new database, run `migrate` on it, and load the file: `mysql NEW < data.sql`.
5. Compare the number of rows in each table, and look for rows without a user or role.

A database from commit `6e110b8` or earlier has an older schema. **That case was not tried.** Its columns with changed types, such as `lockout_end`, do not load as they are: first bring it up to date with the version of this crate before this change.

**Tables of your own** with a foreign key to `user_accounts.id` or `roles.id` need `VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin` in that column. Otherwise MySQL refuses the key with error 3780.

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

## Hashes that take too much

A stored bcrypt hash with a cost over 16 no longer works, and neither does an Argon2id hash with more than 1 GiB (`m=1048576`), or with `m` times `t` over 4,194,304. [Why](security-model.md#sec-18-weak-or-ignored-hashing-settings-fixed). The hashers of this crate have never made such hashes with settings they accept today, so only an import, a hasher of your own or a very old version can have. Look for bcrypt hashes before the upgrade:

```sql
SELECT id, user_name FROM user_accounts
WHERE password_hash LIKE '$2%' AND SUBSTR(password_hash, 5, 2) > '16';
```

For Argon2id, the settings are at the start of the hash, as in `$argon2id$v=19$m=19456,t=2,p=1$`:

```sql
SELECT DISTINCT SUBSTR(password_hash, 1, 29) FROM user_accounts WHERE password_hash LIKE '$argon2id$%';
```

A signed-in user with such a hash gets `IdentityError::PasswordHash`, a 500, from `confirm_password` and `change_password` until the password is reset.

These users have to reset their password. Tell them first. If that will not do, a `PasswordHasher` of your own can check such hashes and answer `SuccessRehashNeeded`, which replaces each at the next sign-in. **Until the last one is gone, a stranger who knows such a user's name can hold up every sign-in.** After the upgrade, `SignInFailure::DamagedHash` in your log shows the ones you missed.

## Confirmed addresses

Flags that are already set stay set, although nothing in the crate has ever checked them. If your application called `confirm_email` without a proof of its own, decide whether to trust them. This asks everyone again:

```sql
UPDATE user_accounts SET email_confirmed = FALSE, phone_number_confirmed = FALSE;
```

No migration is needed for the new tokens.

## Two-factor

The crate now checks the second factor itself, with the feature `mfa`, and takes nobody's word for it: `create_session_after_two_factor` and `set_two_factor_enabled` are gone.

**If your application checked a second factor of its own, its users with two-factor on cannot sign in after the upgrade.** Nothing can take over their secrets. Find them:

```sql
SELECT id, user_name FROM user_accounts WHERE two_factor_enabled = TRUE;
```

Plan this before upgrading, and tell them. For each, `IdentityManager::disable_two_factor_without_proof` turns it off, which ends their sessions. **From then on the password alone is enough**, until they set up an authenticator again. If you cannot accept that, keep the old version, or issue sessions of your own.

To offer two-factor, [create a key](../README.md#two-factor-sign-in) and store it apart from the database. **Back it up, also apart from the backups of the database.** A restored database is useless to the authenticators without its key.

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

### Restoring a backup

A backup brings back what was valid when it was made. On all three databases, a trial showed that **sessions revoked since then work again, and so do used recovery codes and the old password.** Before the application starts:

1. Run `DELETE FROM security_tokens`. It ends every session, reset, confirmation and pending second step.
2. Passwords changed since the backup are the old ones again. If one was changed because someone else knew it, remove or reset it.
3. Recovery codes used since the backup work again. Ask users to make new ones, or reset two-factor where it matters.
4. Check that the key for two-factor is the one from the time of the backup, or newer with the old one still listed. Without it, codes give an error and nobody gets in with one. Recovery codes work.

Do not empty `security_stamp` to sign everyone out: a user without one cannot get a session at all.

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

- User names have at most 256 characters. Other values have [limits](database-design.md#longest-values) too, the same on every database, and null characters are refused.
- `bulk_upsert` refuses a batch that names the same key twice.
- When a change to a user fails, the `UserAccount` you passed stays as it was.
- `revoke_sessions` also ends a sign-in that waits for its second factor, a change of the email address that waits for its confirmation, and a new authenticator that waits for its first code. The last two end with the session in which they were begun, however it ends.
- **Sessions that a version without session IDs started cannot change the address with a mail or set up an authenticator.** `generate_email_change_token`, `begin_enrollment` and `confirm_enrollment` answer `InvalidToken`: let the user sign in again. A custom `SessionStore` has to return `StoredSession::session_id`.
- **For users with two-factor on, `SignInManager::change_password` answers `ProofRequired`** unless the session has a fresh proof with the second factor. Ask with `TwoFactorManager::confirm_identity`, and then call it again with the new token. Nothing changes for other users. **Offer a recovery code and a reset by mail there:** someone who knows the password can pause the authenticator with wrong codes.
- **`SignInManager::change_email` answers `NotAllowed` if `sign_in.require_confirmed_email` is on.** Use `generate_email_change_token` and `confirm_email_change`, which are the better choice without the option too.
- A new authenticator can be confirmed only in the session in which it was begun. One that was begun before the upgrade is refused with `TwoFactorNotSetUp`: the user begins again. Authenticators in use keep working. **Do not go back to an older version** once users have set up an authenticator with this one: it cannot compute their codes.
- A proof of identity dated more than a minute in the future is not fresh.

- A stale save returns `ConcurrencyFailure`, and saving a deleted user returns `UserNotFound`. Both used to return `Ok`. Load the user again and repeat the change.
- `IdentityManager::update` no longer writes `access_failed_count` or `lockout_end`. Use `access_failed`, `reset_access_failed_count` and `set_lockout_end`.
- `change_password` works during an automatic lockout.
- `reset_access_failed_count` no longer lifts an administrator's lockout. `set_lockout_end(None)` lifts every lockout.
- `lockout_end` applies even when lockout is off for the user or in the options.
- With two-factor on, a correct password no longer clears the failure count. An accepted code does.
- `IdentityManager::create` sets `lockout_enabled` to `lockout.allowed_for_new_users`, whatever the user you pass says.
- **`UserAccount::new` and `UserAccount::create` turn `lockout_enabled` on.** They used to leave it off. It matters for users that you save with a store or `UserAccountManager`. Set it to `false` for accounts you exempt, such as service accounts.
- **Reading `IdentityOptions` or `Argon2Options` with serde fails for keys that do not exist**, and for `IdentityOptions` with values that `IdentityOptions::validate` refuses. An application whose file has a misspelt or outdated key does not start. The same happens if you go back to an older version and the file has a newer key.
- Do not read them where an error does not count. **`#[serde(flatten)] Option<IdentityOptions>` and untagged enums turn an error into `None` or another variant, so one misspelt key now loses the whole configuration**, where it used to lose only itself. A group that is read alone, such as `LockoutOptions`, is not validated: call `IdentityOptions::validate` on the whole.
- `with_password_validator` adds a check. A second call used to replace the first. A password over `max_length` gets that reason only, and no check of the host sees it.
- A new password that is the user name or email address, in upper or lower case, is `PasswordValidation`. Existing ones keep working.
- **The entities, `AuthorizedSession` and the types that a store receives are `#[non_exhaustive]`.** Code outside the crate cannot write `UserAccount { … }` any more: call `new` or `create`, and set the fields. The same goes for `Role`, `UserClaim`, `UserLogin`, `UserRole` and `UserToken`. A `match` on `Contact` or `SessionTransport` needs a `_` arm.
- `SignInManager::change_password` answers `InvalidToken` for an invalid session also if the new password is refused. It used to be `PasswordValidation`.
- A password of more than 64 KiB is wrong when it is checked, unless four times `password.max_length` is more. If you have ever allowed longer ones, keep `max_length` at that value.
- `normalize_role_name` returns a text of more than 4,096 bytes as it is, and `RoleManager::find_by_name` finds nothing for it.
- `create`, `update` and `set_phone_number` answer `InvalidPhoneNumber` to a number with line breaks or control characters, or with more than 256 characters. New addresses with `"(),:;<>[\]` are `InvalidEmail`. Stored ones stay.
- `ActionLimits::suggested` has a limit of 60 per hour by address for `PasswordChange` and `EmailChange`. It applies only where you use the address limit. For these two, `limit_address` counts only requests with a session, and answers 401 to all others: put it inside `authenticate` or `authenticate_with`. If you have sessions of your own, call `ActionLimits::acquire_address` in the handler instead.
- With `require_csrf_token`, a form over the host's own `DefaultBodyLimit` gets 413 before the token is checked, if that layer is outside `authenticate_with`.
- `sign_in` reads the user from the database, and returns `SecurityStampMismatch` or `UserNotFound` for a stale copy.
- `reset_password` accepts only tokens from `generate_password_reset_token`. Links sent before the upgrade, which carried the security stamp, stop working.
- `set_email` rotates the security stamp, which signs the user out everywhere. Start a new session if the user should stay signed in. **`set_user_name` and `set_phone_number` do the same.** A new phone number is unconfirmed.
- `IdentityManager::update` does the same if the user name, email address or phone number differs from the stored one. It refuses a different `password_hash` with `ConcurrencyFailure`, unless `security_stamp` is new too: use `set_password`, or set both to import a hash. It also validates a new name or address, and marks a new address or number unconfirmed. **`update` and `create` answer `NotAllowed` if they are asked to set `email_confirmed` or `phone_number_confirmed`, or to change `two_factor_enabled`.** For an import, call `confirm_email_without_proof` afterwards. It reads the user first, which costs one query.
- `set_lockout_end(Some(_))` ends all sessions, and copies of the user loaded earlier can no longer be saved. A custom `UserAccountStore` receives both new stamps there and has to write them.
- `RoleManager` ignores case and surrounding spaces, and sets `normalized_name` itself. Creating `admin` next to `Admin` fails with a unique violation. `Policy::role` and `Principal::has_role` compare names the same way. Claims still match exactly.
- `RoleStore::find_by_name` expects a name that went through `normalize_role_name`. A custom role store has to look up `normalized_name`.
- On MySQL, external login keys, names, emails and token names match exactly. `find_by_login` with another case no longer finds the user, so pass on what the provider sent.
- On MySQL, a request that is given up during a statement or transaction of this crate closes that connection, and the pool opens another. So does a database error in a transaction. **Set up your pool too**: the crate guards only what it runs itself, and transactions of yours can leave a connection behind on which revoked sessions go on: [DB-18](database-design.md#db-18-on-mysql-a-cancelled-request-left-its-transaction-open-fixed-was-high).
- `set_token` replaces an existing value instead of failing.
- A name or address taken during a registration gives `DuplicateUserName` or `DuplicateEmail`, not `Store`.
- `bulk_upsert` returns the number of entities given on every database. It refuses `conflict_columns` that are not a unique key, and fails instead of overwriting a row it finds through another one.
- **`authenticate` and `password_sign_in` no longer return `LockedOut`.** A locked account gives `InvalidCredentials`, like a wrong password. The compiler does not notice code that waits for `LockedOut`, so search for it. The reason is in `SignInAttempt::failure`: log it, but do not show it. `sign_in` still returns `LockedOut`.
- `NotAllowed` is returned only for the right password. Wrong passwords for an unconfirmed account give `InvalidCredentials`, are counted, and can lock it.
- A sign-in with an unknown name takes as long as any other, and can fail with the errors of the password hasher.
- **A stored hash that is damaged, or in a format the hasher does not support, is an error** in `verify_password_async`, `check_password_async` and `change_password`, not a wrong password. That includes a bcrypt hash without the feature `bcrypt`. A sign-in treats every such hash as a wrong password, and sets `failure` to `DamagedHash`. A hasher of your own that tries `Argon2PasswordHasher` first and waits for `Failed` before it tries another format has to look at the format first.
- `RoleManager::update`, and `Repository::update` of the SQL stores, return `sqlx::Error::RowNotFound` if the row does not exist. They used to return `Ok`. A custom store should fail too. `bulk_update` still returns how many rows there were.
- An old hash is upgraded at sign-in also if the password no longer meets the policy.
- Passwords are hashed on Tokio's blocking threads, at most `hashing.max_concurrent` at a time. A custom hasher that depends on the async worker thread, for example on thread-local data, has to change. Create one manager and clone it: each new one has a limit of its own.
- `mıke@x.com` and `mike@x.com` are two addresses, and so are two names that differ like this. See [above](#names-and-email-addresses).
- When `hashing.max_waiting` passwords wait (256 by default), the next request fails at once with `IdentityError::Busy`, which Axum answers with 503 and `Retry-After`. It used to wait without end.
- `create` checks the password before it looks for duplicates. For a taken name *and* a bad password, the error is now about the password.
- `Argon2PasswordHasher::new` returns an error for [weak or excessive settings](security-model.md#sec-18-weak-or-ignored-hashing-settings-fixed), and `salt_len` takes effect. An application that unwraps the result does not start with such settings. Tests that used them to be fast need a hasher of their own.
- Lower Argon2 settings no longer replace stronger hashes at sign-in. After lowering them, the old hashes stay until the password changes.
- `BcryptPasswordHasher` rehashes only hashes with a lower cost.
- Clients with a `Bearer` token see no change from cookie sessions and rate limits: both are off until you set them up. **If you move an existing application to `authenticate_with` and `SessionTransport::Both`,** anonymous `POST` requests from clients that are not browsers get 403, unless you call `allow_clients_without_origin`.
- Email addresses with spaces, line breaks or control characters are rejected. Stored ones stay.

## Code that no longer compiles

| Error | Do this |
| --- | --- |
| `confirm_email` or `confirm_phone_number` takes one more argument, or is not found in code generic over `TIdentityManager` | Send a token from `generate_email_confirmation_token` and pass it on. If you have checked a proof of your own, call `confirm_email_without_proof`. Both need `IdentityManager` |
| `confirm_contact` is missing in a custom `SecurityTokenStore` | Implement it as its documentation says, in one transaction |
| `SignInAttempt::user` is `None` for `RequiresTwoFactor`. **The compiler does not notice this one** | Pass `needs_second_factor` to `start_challenge`. `user` is now there only for a finished sign-in, so that nobody takes a half one for signed in |
| `TwoFactorAttempt::user` is `None` after a refusal. **Nor this one** | The user to log or to write to is in `refused_user` |
| `confirm_email_in_session` is missing in a custom `SessionStore` | Implement it as its documentation says. It must check the token **and that the session with the ID `asked_in` is live**, and change the user, in one step |
| `BcryptPasswordHasher` is not a value | `BcryptPasswordHasher::default()`, or `new(cost)` |
| `verify_password`, `hash_password` or `check_password` is not found | Use the `_async` method of `IdentityManager`. Without an async runtime, call the hasher itself |
| `Uuid` does not implement `IdentityId` | Use [a type of your own](../README.md#extending) that stores it as text. Rows that SQLite holds with 16-byte IDs have to be converted first |
| `UserAccount` or `UserToken` is not `Serialize` | Return `UserProfile::from(&user)`, or a type of your own |
| `UserAccount` or `UserToken` is not `Deserialize` | Accept a type with only the fields the caller may set. A cache or export needs its own type, stored as carefully as the database |
| `reset_password` not found, in code generic over `TIdentityManager`, or a mock that implements it | Use `IdentityManager`, or bound the store with `SecurityTokenStore` |
| `expected UserLoginKey, found String`, or the same for roles and tokens | Pass the whole key to `find_by_id`, `delete` and `bulk_delete` |
| The password hasher may not live long enough | A `PasswordHasher` used in a manager has to be `'static`: let it own its data, or hold an `Arc` |
| `Entity::id` returns a reference | Return the ID itself: `self.id.clone()`. Callers drop the `*` or `.clone()` |
| `String` is not the `Entity::Id` of `UserRole`, `UserLogin` or `UserToken` | Custom stores for these take the key types |
| `SecurityTokenStore` is not implemented for a custom user store | Implement it to use password reset. The rest works without |
| `SessionStore` is not implemented for a custom user store | Implement it as well to use sessions |
| `change_email`, `generate_email_change_token` or `begin_enrollment` takes one more argument | Pass the user's **current password** as the new second argument (after the session): `change_email(session, password, email)`, `generate_email_change_token(session, password, email)`, `begin_enrollment(session, password, current)`. A stolen session alone could otherwise take the account over (RT-A10-1). Ask the user for it on the page, as `change_password` already does. The password is counted like `confirm_password`; an account with none answers `PasswordMismatch` |
| `create_session_after_two_factor` or `set_two_factor_enabled` is not found | See [Two-factor](#two-factor) |
| `TwoFactorStore` is not implemented for a custom user store | Implement it to use `TwoFactorManager` or `disable_two_factor_without_proof`. The rest works without |
| `SessionStart` or `StoredSession` cannot be built as a literal | Use `SessionStart::new` and `StoredSession::new` |
| `remove_login` or `remove_claim` takes one more argument | Pass the ID of the user who must own it first, as in `remove_claim(&user_id, &claim_id)`. A custom store has to check it in the same statement |
| `auto_migrate`, `require_unique_email`, `IdentityConfig`, `DatabaseProvider`, `IdentityIdType`, `LookupNormalizer`, `IdentityResult`, `IdentityErrorDescription`, `generate_random_bytes`, or a method of `IdentityBuilder` or `Dialect` is not found | They did nothing, or not what they said, and are gone. Call `migrate` yourself. Email addresses are always unique. **An options file with `auto_migrate` or `require_unique_email` is refused:** remove the keys |
| `sign_in` takes one argument less | Leave out `is_persistent`, which did nothing. Use `SessionStart::persistent` |
| Non-exhaustive patterns in a `match` on `IdentityError` or `SignInResult` | Add a `_` arm. For `SignInResult`, let it refuse the sign-in |

Code that is generic over the database and uses `AuthorizationStore` of the SQL stores needs one more bound: `for<'c> &'c mut <DB as Database>::Connection: Executor<'c, Database = DB>`. The other stores ask for it already.

A user without a security stamp, such as an imported one, cannot get a session or a reset token. Call `update_security_stamp` once for each.
