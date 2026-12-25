# Two-factor design (W-12)

TOTP codes from an authenticator app, and recovery codes. **Planned, not implemented.** Overview: [authentication-architecture.md](authentication-architecture.md).

## Current implementation

| Part | Status |
| --- | --- |
| `two_factor_enabled`; `authenticate` answers `RequiresTwoFactor` | Verified |
| `create_session` refuses while the flag is on | Verified |
| Changing the flag renews the security stamp and ends sessions | Verified |
| Resetting the password leaves the flag alone, so the second factor is still needed | By reading |
| `create_session_after_two_factor` | Partial: takes the host's word, with no proof |
| `set_two_factor_enabled` | Partial: needs no secret and no code |

## Missing capabilities

Everything that makes the flag mean something: enrolment, secrets, codes, challenge, attempt limits, recovery and reset.

## Security requirements

1. No session before the second factor, by any route.
2. A code works once ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), section 5.2), also when sent twice at the same moment.
3. A recovery code works once. At 128 random bits it may be stored as a plain hash. [NIST](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) asks for a slow, salted one below 112 bits.
4. At most 100 wrong codes in a row for one authenticator, then it is disabled. This is NIST's upper bound. We also count over 30 days, and success does not reset that count.
5. The limits hold for every place that accepts a code, not only sign-in.
6. The TOTP secret is encrypted, with the key outside the database, and is shown once.
7. Turning two-factor on, off, or to another device ends all sessions and needs a [fresh proof](session-security-design.md#fresh-proof).
8. A stolen session alone cannot enrol, replace or remove an authenticator.

### Why lockout is not enough

A code has 6 digits, and with one step of clock tolerance three codes are valid at a time: 3 in 1,000,000 per guess.

| Limit | Guesses in a year | Chance of a hit |
| --- | --- | --- |
| Today's lockout: 5 failures, then 5 minutes | About 525,600 | **79%** |
| 100 wrong codes in a row, and the owner signs in once a day, which resets the count | 36,500 | 10% |
| **Planned:** also 100 wrong codes in any 30 days, whatever the owner does | About 1,200 | **0.4%** |

The attacker must know the password first. That is exactly the case two-factor exists for.

## Proposed architecture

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
- Confirming is one transaction: activate the secret, record its step as used, store the recovery codes, set the flag, renew both stamps. The user row is locked first, so two confirmations cannot mix.
- The host turns the link into a QR code. The crate does not, which saves an image dependency.

### Secret storage

```rust
// Sketch.
pub trait SecretProtector: Send + Sync {
    type Error: Error + Send + Sync + 'static;
    fn protect(&self, context: &[u8], plain: &[u8]) -> impl Future<Output = Result<String, Self::Error>> + Send;
    fn unprotect(&self, context: &[u8], stored: &str) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;
}
```

- **There is no default and no plain-text version.** Without a protector, `TwoFactorManager` cannot be built.
- The crate offers one built on XChaCha20-Poly1305 with a list of keys. Each value names its key, so keys can be replaced: new values use the newest, old ones are encrypted again when next used.
- `context` holds the purpose and user ID, so a value copied to another user's row does not decrypt.
- It is asynchronous because a key service may be behind it.
- If the key is lost, authenticators are lost. Recovery codes still work, because they are only hashed.

### Challenge

After the right password, `start_two_factor(user)` stores a row in `security_tokens` with purpose `two-factor`: valid for 5 minutes, tied to the security stamp, with 5 attempts. Its token goes to the client, in a cookie of its own for browsers. It says nothing about the user.

### Checking a code

| Step | Statement | Protects against |
| --- | --- | --- |
| 1 | Add 1 to the challenge's `attempts` if it is live and below 5 | Parallel guesses at one challenge |
| 2 | Add 1 to the user's `failed_count` and 30-day count if both are below 100 and no pause applies. **The same statement** sets the pause at every fifth | Guesses spread over many challenges |
| 3 | Compare with the codes of the previous, current and next step, in constant time | |
| 4 | Set `last_used_step` to the matched step **if it is higher** than the stored one and the secret is unchanged. Set `failed_count` to 0, and take this attempt off the 30-day count | Using a code twice |
| 5 | Turn the challenge into a session | A session without a challenge |

Steps 1 and 2 count **before** the check, so guesses in flight are all counted. Every fifth wrong code in a row starts a pause of 15 minutes. At 100, in a row or in 30 days, the authenticator is disabled. Two-factor stays **on**: recovery codes or an administrator are the way back.

**Every other place that takes a code runs steps 2 to 4:** turning off, changing device, new recovery codes.

**The price:** someone who knows the password can disable the owner's authenticator, in no less than 4 hours and 45 minutes because of the pauses. That is accepted, because the alternative is to let them keep guessing. The owner is told at the first pause and can change the password. Strangers cannot do this.

### Finishing

One statement turns the challenge into the session, so there is no moment in between:

```sql
UPDATE security_tokens
SET token_hash = :session, purpose = 'session', session_id = :id, auth_methods = :methods,
    created_at = :now, authenticated_at = :now, expires_at = :end, idle_expires_at = :idle, attempts = 0
WHERE token_hash = :challenge AND purpose = 'two-factor' AND expires_at > :now
  AND EXISTS (SELECT 1 FROM user_accounts u
              WHERE u.id = security_tokens.user_id AND u.security_stamp = security_tokens.security_stamp
                AND (u.lockout_end IS NULL OR u.lockout_end <= :now))
```

It works once, because the challenge no longer exists afterwards. If the stamp changes at the same moment, the new session carries the old stamp and is invalid from the start.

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
| Turn off | User | A fresh proof, and a current code or recovery code in the same call | Deletes secret and codes, clears the flag, renews both stamps |
| Change device | User | A current code, then a code from the new device | As for enrolment |
| Lost device | User | A recovery code to sign in, then another to turn it off | As above |
| Reset | Administrator | The host's own check of who is asking, and a log entry | As "turn off" |
| Reset by mail | Nobody | - | **Not offered.** It would turn two factors into one mailbox |

After an administrator's reset the password alone is enough. The host should require a new password first if the account may be compromised.

## Public API changes

```rust
// Sketch. Names may change.
impl SignInManager { // for stores with TwoFactorStore
    async fn start_two_factor(&self, user: &UserAccount<TId>) -> Result<SecretToken, _>;
    async fn complete_two_factor(&self, challenge: &str, factor: SecondFactor<'_>) -> Result<TwoFactorOutcome<TId>, _>;
}
impl TwoFactorManager {
    begin_enrollment, confirm_enrollment, disable, regenerate_recovery_codes, reset_by_administrator, status
}
```

- `TwoFactorOutcome` tells the caller only accepted or refused. As with `SignInAttempt`, the reason is separate and for logs.
- `create_session_after_two_factor` is for hosts with a second factor of their own. It gets a name that says it checks nothing, and the old name is deprecated ([PD-3](authentication-architecture.md#decisions-needed)).
- `update` refuses a changed `two_factor_enabled`, and `set_two_factor_enabled` goes. Hosts with their own second factor use a new `set_external_two_factor`, which works without the `mfa` feature and refuses users who have an authenticator here. This is a breaking change.

## Database schema changes

| Table | Columns | Notes |
| --- | --- | --- |
| `user_totp` | `user_id` (key), `secret` null, `pending_secret` null, `pending_expires_at` null, `last_used_step` null, `failed_count` default 0, `window_failures` default 0, `window_start` null, `retry_after` null, `confirmed_at` null | Deleted with the user |
| `user_recovery_codes` | `user_id` and `code_hash` (key), `created_at`, `used_at` null | Deleted with the user |

On MySQL, `code_hash` uses `utf8mb4_0900_bin`. The challenge uses the columns that [F-1](session-security-design.md#session-record-milestone-item-f-1) adds.

## Cargo features and dependencies

Feature `mfa`, off by default: `totp-rs` 6.0 (MIT) and `chacha20poly1305` 0.11 (MIT or Apache-2.0). SHA-1, 6 digits, 30 seconds and a secret of 160 bits, because some apps silently ignore other settings.

**To check first:** `Totp::check` in version 6 returns `Option<u64>`. Confirm that the number identifies the matched step. If not, compare with `generate` for each step.

## Backward compatibility

- Without the feature, nothing changes except the two API points above.
- A user whose flag is on but who has no authenticator, because the host runs its own factor, gets a clear error from `start_two_factor`, never a session.
- Migrations only add. The previous version keeps working during the upgrade, and ignores the new tables.

## Testing strategy

- The examples of RFC 6238, for SHA-1.
- On all three databases: the same code twice, and 20 times in parallel; one recovery code in parallel; parallel guesses at one challenge and across many; stamp change, lockout and deletion between the two steps; two enrolments at once.
- Refused: challenge used as a session, session used as a challenge, another user's challenge, expired challenge, value copied from another user, wrong key.
- A search of all tables and logs for the secret and the codes in plain text.
- The hash and statement counts of sign-in from R-10 stay the same for every refusal of the password.

## Acceptance criteria

- [ ] With two-factor on, no public method that issues a session succeeds without an accepted code, except the one named for hosts with their own factor.
- [ ] Of any number of simultaneous uses of one code, exactly one succeeds, on each database.
- [ ] After 100 wrong codes, in a row or in 30 days with the owner signing in between, the right code is refused too. This also holds when they are spread over many challenges, sent in parallel, or sent to other actions, and with `lockout_enabled = false`.
- [ ] Turning on, off, changing device and resetting each end every earlier session.
- [ ] No secret or code is stored or logged in plain text.
- [ ] A session alone, without a fresh proof, cannot change two-factor settings.
- [ ] RFC 6238 examples pass, and a manual test with two authenticator apps succeeds.

## Dependencies on other workstreams

Needs F-1 and F-2. For browsers it needs the cookies of W-13. W-14 adds limits by address, but the limits above do not rely on it. W-15 sends its users through the same challenge.
