# Two-factor design (W-12)

TOTP codes from an authenticator app, and recovery codes. **Implemented**, behind the feature `mfa`. How to use it: [README](../README.md#two-factor-sign-in). Overview: [authentication-architecture.md](authentication-architecture.md).

## Before this work

`two_factor_enabled` was a flag without a second factor behind it. `create_session` refused while it was on, but `create_session_after_two_factor` took the host's word, and `set_two_factor_enabled` needed neither a secret nor a code.

## Security requirements

1. No session before the second factor, by any route.
2. A code works once ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), section 5.2), also when sent twice at the same moment.
3. A recovery code works once. At 128 random bits it may be stored as a plain hash. [NIST](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) asks for a slow, salted one below 112 bits.
4. At most 100 wrong codes in a row for one authenticator, then it is disabled. This is NIST's upper bound. We also count over time, and success does not reset that count.
5. The limits hold for every place that accepts a code, not only sign-in.
6. The TOTP secret is encrypted, with the key outside the database, and is shown once.
7. Turning two-factor on, off, or to another device ends all sessions and needs a [fresh proof](session-security-design.md#fresh-proof).
8. A stolen session alone cannot enrol, replace or remove an authenticator. Enrolling or replacing takes the **current password, entered again at the call**, on top of a recent sign-in (and, with two-factor already on, a code from the old device); a recent password sign-in is not accepted on its own, because a stolen session is recently signed in without its thief knowing the password (RT-A10-1). The password is counted as `confirm_password` counts it: five wrong ones end the session. Removing an authenticator still takes the factor (`disable`), or an administrator. Turning two-factor on or off does not renew any proof.

### Why lockout is not enough

A code has 6 digits, and with one step of clock tolerance three codes are valid at a time: 3 in 1,000,000 per guess.

| Limit | Guesses in a year | Chance of a hit |
| --- | --- | --- |
| Lockout alone: 5 failures, then 5 minutes | About 525,600 | **79%** |
| 100 wrong codes in a row, and the owner signs in once a day, which resets the count | 36,500 | 10% |
| **Now:** also 100 wrong codes in two adjacent windows of 30 days, whatever the owner does | About 600 | **0.2%** |

The windows are fixed: a new one starts with the first code after the last has ended, and the count of the one before is kept. Any period of 30 days lies within two of them, so none can hold more than 100. An owner who mistypes 100 times in up to 60 days is affected too.

The attacker must know the password first. That is exactly the case two-factor exists for — and, since RT-A10-1, it holds for enrolment too: the current password is required at the call, so a thief with only a session can neither guess codes here nor turn two-factor on to lock the owner out.

## Architecture

### Enrolment

```mermaid
sequenceDiagram
    participant U as User
    participant H as Host
    participant T as TwoFactorManager
    U->>H: Turn on, with password
    H->>T: begin_enrollment(session)
    T-->>H: Secret and otpauth link, once
    U->>H: First code
    H->>T: confirm_enrollment(session, code)
    T-->>H: 10 recovery codes and a new session
```

- Both calls take the session, not just the user, and refuse one without a fresh proof.
- The new secret waits in `pending_secret` and replaces nothing until a code from it is accepted.
- It is encrypted together with a hash of the session ID and the security stamp. Only the session that began can confirm it, as long as the stamp is the same. So `revoke_sessions`, a new password and every other change that ends sessions end it too. A session without an ID, from an old version, cannot begin. After it is confirmed, the hash stays in front of the secret and means nothing. Only a value of exactly 52 bytes, 32 for the hash and 20 for the secret, is taken to have one.
- Confirming is one transaction: activate the secret, record its step as used, store the recovery codes, set the flag, renew both stamps. The user row is locked first, so two confirmations cannot mix.
- The host turns the link into a QR code. The crate does not, which saves an image dependency.

### Secret storage

The trait `SecretProtector` has `protect`, `unprotect` and `is_outdated`.

- **There is no default and no plain-text version.** Without a protector, `TwoFactorManager` cannot be built.
- The crate offers `SecretKeys`, built on XChaCha20-Poly1305 with a list of keys. Each value names its key, so keys can be replaced: new values use the newest, old ones are encrypted again when their owner next enters a code. **Remove an old key only when no value names it any more**, or the others cannot sign in with codes: `SELECT COUNT(*) FROM user_totp WHERE secret LIKE 'v1.NAME.%' OR pending_secret LIKE 'v1.NAME.%'`.
- `context` holds the purpose and user ID, so a value copied to another user's row does not decrypt.
- It is asynchronous because a key service may be behind it.
- If the key is lost, authenticators are lost. Recovery codes still work, because they are only hashed. A secret that cannot be decrypted is an error and counts as no attempt.

### Challenge

After the right password, `start_challenge(user)` stores a row in `security_tokens` with purpose `two-factor`: valid for 5 minutes, tied to the security stamp, with 5 attempts. Its token goes to the client, in a cookie of its own for browsers. It says nothing about the user.

### Checking a code

| Step | Statement | Protects against |
| --- | --- | --- |
| 1 | Add 1 to the challenge's `attempts` if it is live and below 5 | Parallel guesses at one challenge |
| 2 | Add 1 to the user's `failed_count` and 30-day count if both are below 100 and no pause applies. **The same statement** sets the pause at every fifth | Guesses spread over many challenges |
| 3 | Compare with the codes of the previous, current and next step, in constant time | |
| 4 | Set `last_used_step` to the matched step **if it is higher** than the stored one and the secret is unchanged. Set `failed_count` to 0, and take this attempt off the 30-day count | Using a code twice |
| 5 | Turn the challenge into a session | A session without a challenge |

Steps 1 and 2 count **before** the check, so guesses in flight are all counted. Every fifth wrong code in a row starts a pause of 15 minutes. At 100, in a row or in 30 days, the authenticator is disabled. Two-factor stays **on**: recovery codes or an administrator are the way back.

**Every other place that takes a code runs steps 2 to 4:** turning off, changing device, new recovery codes, and `confirm_identity`. They share one function with the sign-in.

The first code of a **new** device is different: there is no authenticator yet to disable. It counts as an attempt at the session, which ends after five.

**The price:** someone who knows the password can disable the owner's authenticator, in no less than 4 hours and 45 minutes because of the pauses (faster if the owner signs in meanwhile, which ends a row). That is accepted, because the alternative is to let them keep guessing. The owner is told at the first pause. To change the password then, the owner needs a recovery code or a reset by mail, because the change takes a second factor too. Codes that are refused without a check do not count in the owner's session. Strangers cannot do this.

### Finishing

One transaction locks the user, checks the stamp and an administrator's lockout, and turns the row of the challenge into that of the session, with a new hash and purpose. The ID stays.

It works once, because the challenge no longer exists afterwards. A change of the user comes either before it, and the challenge is refused, or after it, and ends the session.

The same transaction clears the count of wrong **passwords**, unless an automatic lockout is running.

If this step fails after the code was used, the user signs in again with the next code.

### Recovery codes

- Ten codes of 128 bits, shown once in groups, stored as SHA-256 with a purpose of their own.
- Using one is `UPDATE ... SET used_at = :now WHERE user_id = :user AND code_hash = :hash AND used_at IS NULL`. One changed row means accepted. Then the challenge becomes a session, marked `recovery`.
- A recovery code counts as an attempt at the challenge, but works while the authenticator is paused or disabled.
- New codes replace all old ones in one transaction, and need a current code.
- The host should tell the user by mail when one is used, and ask them to set up a new device.

### Turning off and resetting

| Action | Who | Needs | Effect |
| --- | --- | --- | --- |
| Turn off | User | A fresh proof (the password is enough), and a current code or recovery code in the same call | Deletes secret and codes, clears the flag, renews both stamps |
| Change device | User | A current code, then a code from the new device | As for enrolment |
| Lost device | User | A recovery code to sign in, then another to turn it off | As above |
| Reset | Administrator, with `IdentityManager::disable_two_factor_without_proof` | The host's own check of who is asking, and a log entry | As "turn off". Works without the feature `mfa` |
| Prove one's identity, before something else | User, with `confirm_identity` | Password and code in one call | A new token, and a fresh proof with both factors |
| Reset by mail | Nobody | - | **Not offered.** It would turn two factors into one mailbox |

After an administrator's reset the password alone is enough. The host should require a new password first if the account may be compromised.

## Public API

| Type | Methods |
| --- | --- |
| `TwoFactorManager` (`mfa`) | `start_challenge`, `complete_sign_in`, `confirm_identity`, `begin_enrollment`, `confirm_enrollment`, `regenerate_recovery_codes`, `disable`, `status` |
| `IdentityManager` | `disable_two_factor_without_proof` |
| `SessionCookieOptions` (`web`) | `find_token`, to read the challenge from a cookie of its own |

- `TwoFactorAttempt` has a session or none. As with `SignInAttempt`, the reason is separate and for logs.
- **`create_session_after_two_factor` and `set_two_factor_enabled` are gone**, and nothing replaces them ([PD-3](authentication-architecture.md#decisions-needed)). `create_session_with` refuses a claimed second factor, and `create` and `update` refuse to change the flag. A host with a second factor of its own can no longer use the sessions of this crate for users who have the flag on.

## Database schema changes

| Table | Columns | Notes |
| --- | --- | --- |
| `user_totp` | `user_id` (key), `secret` null, `pending_secret` null, `pending_expires_at` null, `last_used_step` null, `failed_count`, `previous_failures` and `window_failures` default 0, `window_start` null, `retry_after` null, `confirmed_at` null | Deleted with the user |
| `user_recovery_codes` | `user_id` and `code_hash` (key), `created_at`, `used_at` null | Deleted with the user |

On MySQL, `code_hash` uses `utf8mb4_0900_bin`. The challenge uses the columns of the [session record](session-security-design.md#session-record-milestone-item-f-1).

## Cargo features and dependencies

Feature `mfa`, off by default. SHA-1, 6 digits, 30 seconds and a secret of 160 bits, because some apps silently ignore other settings.

| Crate | For | New in `Cargo.lock` |
| --- | --- | --- |
| `chacha20poly1305` 0.11 | Encrypting secrets | Yes, with `aead`, `poly1305` and `universal-hash` |
| `hmac` 0.13, `sha1` 0.11 | The codes | No |

**Not used: `totp-rs`,** which this design had proposed. The calculation is about 15 lines on top of `hmac`. It is checked with the examples of RFC 6238, and we need the number of the matched step.

## Backward compatibility

- Without the feature, nothing changes except the removed methods above.
- A user whose flag is on but who has no authenticator, because the host ran its own factor, gets `TwoFactorNotSetUp` from `start_challenge`, never a session. An administrator can reset such a user: see the [upgrade guide](upgrading.md#two-factor).
- Migrations only add. The previous version keeps working during the upgrade, and ignores the new tables.

## Testing strategy

- The examples of RFC 6238, for SHA-1.
- On all three databases: the same code twice, and 20 times in parallel; one recovery code in parallel; parallel guesses at one challenge and across many; stamp change, lockout and deletion between the two steps; two enrolments at once.
- Refused: challenge used as a session, session used as a challenge, another user's challenge, expired challenge, value copied from another user, wrong key.
- A search of all tables and logs for the secret and the codes in plain text.
- The hash and statement counts of sign-in from R-10 stay the same for every refusal of the password.

## Acceptance criteria

Tested on SQLite, PostgreSQL and MySQL by [`tests/contract/two_factor.rs`](../tests/contract/two_factor.rs).

- [x] With two-factor on, no public method that issues a session succeeds without an accepted code.
- [x] Of any number of simultaneous uses of one code, exactly one succeeds, on each database.
- [x] After 100 wrong codes, in a row or in 30 days with the owner signing in between, the right code is refused too. This also holds when they are spread over many challenges, sent in parallel, or sent to other actions, and with `lockout_enabled = false`.
- [x] Turning on, off, changing device and resetting each end every earlier session.
- [x] No secret or code is stored or logged in plain text.
- [x] A session alone, without a fresh proof, cannot change two-factor settings.
- [x] The RFC 6238 examples pass, and a separate calculation in Python gives the same codes.
- [ ] **A manual test with two authenticator apps succeeds.** Not done: it needs a phone. Run `cargo run --example browser_app --features mfa`.

## Dependencies on other workstreams

Needs F-1 and F-2. For browsers it needs the cookies of W-13. W-14 adds limits by address, but the limits above do not rely on it. W-15 has to send its users through the same challenge.
