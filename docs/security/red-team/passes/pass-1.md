> The attacker's report of pass 1, word for word, 27 December 2026. Its IDs and severities are those of the attacker. [The combined report](../RED_TEAM_REPORT.md) says what was checked again, and what was corrected.

# Red-team pass 1: authentication, enumeration, passwords, credential storage

**Result:** no way found to take over an account, get in without credentials, or skip the second factor. Two Medium findings, both about password checks that vanish without a word. The rest is Low or Informational. This does not show that the area is secure.

**PoC (all tests):** `/private/tmp/claude-501/s/010939048902/scratchpad/rt/a1/tests/contract/redteam_auth.rs`, plus one `mod` line in `tests/contract/mod.rs` of the copy. `rt_*` tests pass when the attack works, `stop_*` tests pass when it is stopped. I wrote only in the copy and its `rt` folder.

**Run**, in the copy, after sourcing `env.sh`:
- `cargo test --all-features --test sqlite redteam -- --test-threads=4 --nocapture`, and the same with `postgres` and `mysql`. Result: 16 passed, 0 failed on each (SQLite 3.54.1, PostgreSQL 17, MySQL 8.4).
- Timing and memory: `--release`, and `-- --ignored --test-threads=1`.
- Output: `/private/tmp/claude-501/s/010939048902/scratchpad/rt/a1_sqlite.txt`, `a1_pg.txt` and `a1_my.txt` in the same folder. The release output was not saved to a file; its deciding lines are below.

## Findings

### RT-101: A second `with_password_validator` removes the first (H-104, B-3)
**Medium. Confidence high. Library defect.**
- **Where:** `src/services/identity/identity_manager.rs:150-153`, forwarded by `sign_in_manager.rs:129`.
- **Precondition:** the host calls it twice, for example a list of common passwords and a rule of its own. The method documentation and README say "adds a check".
- **Impact:** users get common passwords that the host believes are blocked, which helps password spraying. No error, warning or type hint.
- **Expected / observed:** both checks apply / only the last one does.
- **Evidence:** `rt_h104_second_validator_removes_first`, all three databases. Control: with one validator the password is refused. `H-104: control refused; with a 2nd validator the banned password registers, sign-in Success`
- **Fix:** keep a `Vec` of validators and run all. Add a test with two.

### RT-102: A validator set on `IdentityManager` is not used by `SignInManager`
**Medium, lower end. Confidence high. Library trap (API and documentation).**
- **Where:** `SignInManager::new` (`sign_in_manager.rs:117-125`) always builds its own `IdentityManager`, and none can be passed in. `README.md:464` says to add the check with `SignInManager::with_password_validator` **or** `IdentityManager::with_password_validator`.
- **Precondition:** a host registers users through its own `IdentityManager` with a validator, and changes passwords with `SignInManager::change_password`, the recommended method. By reading, the same applies to different `IdentityOptions`, and each manager gets its own hashing limit.
- **Evidence:** `rt_h104b_…`, all three databases: `IdentityManager refuses, SignInManager::change_password accepted the banned password`
- **Not exposed:** a host with one `SignInManager` that uses `identity_manager()`, as the examples do.
- **Fix:** a constructor `SignInManager::from_identity_manager`, and a corrected README.

### RT-103: The limits for hash settings do not apply to stored hashes (H-107)
**Low. Confidence high for bcrypt; the Argon2 memory part is by reading. Library hardening.**
- **Where:** `argon2_password_hasher.rs`, `verify_password`; the same in `bcrypt_password_hasher.rs`.
- **Precondition:** a hash above the crate's own limits is in the database, through an import or write access. A stranger who knows the user name then triggers it.
- **Impact:** each guess occupies a hashing place for the whole time. By reading, a locked account is still hashed, so lockout does not end this. As many parallel guesses as `max_concurrent` stop every sign-in.
- **Evidence:** `rt_h107_…`, release, SQLite, `max_concurrent = 1`. Control: `BcryptPasswordHasher::new(17)` is refused. `normal sign-in 14.537292ms alone, 7.244961667s while one stranger's guess at the imported user runs`. Debug builds: 33 to 35 s on all three.
- **Not run:** Argon2 above 1 GiB, to spare the machine. `argon2-0.5.3/src/lib.rs:230` allocates `vec![Block::default(); block_count]` from the settings in the hash, which `HashingOptions` does not count. A failed allocation would normally abort the process.
- **Fix:** refuse stored settings above the upper limits before computing, and treat them as `DamagedHash`.

### RT-104: Users imported through the store have no lockout, and the checklist does not say so
**Low. Confidence high. Mostly host's responsibility, documentation gap.**
- **Where:** `UserAccount::new` sets `lockout_enabled: false`, and only `IdentityManager::create` turns it on. The security-model checklist says to give imported users a stamp, but mentions lockout only for "existing users" after an upgrade.
- **Impact:** unlimited guesses at imported accounts, even with `lockout_on_failure: true`.
- **Evidence:** `stop_imported_without_stamp_name_or_email`, all three: `imported user after 12 failures: lockout_enabled=false, right password Success`
- **Fix:** default to `true` in `UserAccount::new`, or add lockout to the import item.

### RT-105: Long passwords use the async thread and the waiting queue (H-106)
**Low. Confidence high. Shared: the host should limit bodies, and the documentation says so.**
- **Where:** `DefaultPasswordValidator::validate` walks the whole text, with a `HashSet`, even when it is too long. `SignInManager::change_password:615` does this **before** it looks at the session. `validate_user_name` checks its length last. `authenticate` has no limit for passwords, while names have `LONGEST_LOOKUP`.
- **Evidence:** release, SQLite, 9 samples each, medians:

| Call | Median |
| --- | --- |
| `create`, refused, short password | 0.00 ms |
| `create`, refused, 2 MB password | 16.25 ms on the async thread |
| `change_password`, invalid session, 2 MB | 16.34 ms on the async thread |
| `create`, 2 MB user name | 10.32 ms |
| `authenticate`, 16 B / 2 MB / 20 MB | 14.82 / 16.67 / 34.44 ms |

- **Memory:** 100 waiting sign-ins with 2 MB each: `RSS 36 -> 225 MiB`. By calculation, about 500 MB with the default queue on 8 cores, not counting the host's own copy.
- **Fix:** check length first and stop there; check the session first; refuse sign-in passwords above a few KiB, with the same work for everyone.

### RT-106: Options that switch a protection off are accepted silently (H-110)
**Low. Confidence high. Library hardening.** Evidence: `rt_h110_…`, all three databases.
- `default_lockout_secs = 0`: 40 wrong guesses, never locked, then the right password works.
- A misspelt key in a configuration file is ignored: `max_failed_attemps: 3` leaves 5, and `signin.require_confirmed_email: true` leaves it off.
- `required_length = 0` with `required_unique_chars = 0` accepts an empty password.
- Harmless: `max_failed_attempts = 0` locks at the first failure, and `u64::MAX` lifetimes do not overflow.
- **Fix:** `deny_unknown_fields`, and a `validate()` for the options, as the Argon2 settings already have.

### RT-107: Phone numbers are not checked at all
**Low. Confidence high.**
- **Where:** `set_phone_number` and `create`. SEC-15 fixed the same for email.
- **Evidence:** `rt_phone_number_is_not_validated`, all three: `"+1555\r\nBcc: victim@example.com"` is stored. A null character or 300 characters gives `IdentityError::Store`, which the web layer answers with 500 instead of 400.
- **Fix:** refuse control characters and excess length with `InvalidPhoneNumber`.

### RT-108: Small items
**Informational.**
- A password equal to the user name and address is accepted (`rt_password_equal_to_email`). `PasswordValidator::validate` does not receive the user, so a host cannot check this there.
- `validate_email` accepts `x,victim@example.com`, `<victim@example.com>`, a zero-width space and U+202E. Tokens go to the stored text, so I see no takeover, but a mailer may read a list, and one mailbox can have several accounts.
- `a@βόλοσ.example` finds `a@βόλος.example`. These can be two different domains. It matters only to a host that mails the address as typed.
- `update_security_stamp` with a copy from before a hash upgrade writes the weaker hash of the **same** password back. The model describes this effect, and the next sign-in replaces it.

## Timing (H-105)

Release, Argon2 defaults, wrong password, 60 interleaved samples per case. Median ms (quartiles). The machine was busy (load 7 to 11).

| Case | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| Unknown | 15.29 (14.88-16.70) | 21.77 (21.09-23.05) | 24.13 (22.68-25.81) |
| Wrong, counted | 15.24 (14.86-16.80) | 22.86 (22.20-24.14) | 26.64 (25.54-28.20) |
| Locked | 15.46 (14.76-16.51) | 22.29 (21.30-23.31) | 23.96 (22.70-25.91) |
| No password | 15.11 (14.85-16.77) | 23.23 (22.22-24.54) | 26.52 (25.20-28.50) |
| Damaged hash | 15.21 (14.82-16.66) | 22.65 (21.64-24.24) | 26.19 (25.27-28.17) |
| Argon2, 7 MiB x 5 | 12.92 (12.66-13.51) | 21.04 (19.92-22.32) | 23.85 (22.48-25.57) |
| bcrypt 12 | 238.01 (234.53-247.65) | 246.36 (244.43-251.02) | 250.98 (249.26-256.26) |

Confirmed, but already recorded under SEC-3: a bcrypt user is visible with one request, and a counted failure takes about 2.5 ms longer on MySQL and 1 ms on PostgreSQL. The small differences need a quiet machine.

## Attacks that were stopped

| Attack | Stopped by | Rounds (each database) |
| --- | --- | --- |
| H-101, H-103: 4 sign-ins with an outdated hash against set password, reset, administrator lock, delete or remove password | Stamps checked in `complete_sign_in`, `issue_session` and `upgrade_password_hash` | 120 x 4. Sessions issued: 419 SQLite, 283 PostgreSQL, 282 MySQL. None was live afterwards, and the old password never worked |
| H-102: token for another user or purpose, reuse, address changed and changed back, 4 resets and 4 confirmations in parallel | Purpose and address in the hash, stamp, one statement | 30 x 8. Exactly one reset each, at most one confirmation |
| Name moves to another user during a sign-in | The result is tied to the hash it was checked against | 1, forced with a hook |
| H-108: 17 look-alike names (dotless i, long s, Kelvin sign, null, no-break space, fullwidth, `%`, `_`, quote), also as addresses | `normalize`, null check | 1. No difference between databases |
| Reset with two-factor on | The flag stays. `create_session` gives `NotAllowed`, sign-in `RequiresTwoFactor` | 1 |
| Imported user without stamps, name or address | No session (`SecurityStampMismatch`), empty names find nobody, a second stale save is refused | 1 |
| 6 registrations at once with the same name or address | Unique index, reported as a duplicate | 20 x 6, one winner each |
| bcrypt over 72 bytes | A password with the same first 72 bytes signs in, as documented, but never becomes the new hash | 1 |

## False positives
- I expected bcrypt errors to quote the stored hash. Version 0.19.3 uses fixed texts, and 7 damaged hashes leaked nothing beyond one stray character of a broken setting.
- `Debug` of the managers contains "password", but only as an option name. The database password does not appear.
- MySQL's `Display` and PostgreSQL's `Debug` of a store error contain the address. That is documented; through the manager it becomes `DuplicateEmail`.

## Not tested
- Argon2 hashes above 1 GiB; what RT-103 does with all cores and default settings.
- `renormalize_users`: read only, nothing found, not attacked while users change.
- Timing over a network or on a quiet machine, and the amplification of row locks by parallel guesses.
- `NotAllowed` and `ConcurrencyFailure` as password oracles: read only. A second factor with a real authenticator: pass 2.
- Feature sets other than all features.

## Gaps in the test suite
- Two validators; a validator on a separate `IdentityManager`.
- Stored hashes above the limits.
- Zero and extreme lockout options, unknown configuration keys.
- Very long passwords and names, and work on the async thread before hashing.
- Line breaks and null characters in phone numbers.
- Lockout of users created through the store.
- A name that changes owner during a sign-in.
