# External logins in single steps: architecture review of the design

- **Date:** 2027-01-02
- **Commit:** `1e5f7a960fde646eef949ad04431139985f8e86f` in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/merge2`, plus the untracked `docs/external-logins-design.md`. The T-09 log section there stops after the first report, so I read the later rounds in `/Users/meccar/Projects/axum-identity/docs/security/red-team/REMEDIATION_LOG.md`
- **Scope:** the design against managers, store traits, SQL stores, migrations, README "External logins" and `docs/oauth-oidc-design.md`. SQLite, PostgreSQL and MySQL by reading. No test or build was run.
- **Verdict:** **Build with changes.** One new trait, one transaction per operation and the user row first are right. The supertrait, one error, two return types, the store contract and some lock details must change first.

Everything below is **READ** unless marked otherwise. "MySQL RR" is its default isolation level, `REPEATABLE READ`. Statements about database locking come from knowledge of the engines, not from a run. Paths are relative to the tree above.

## What holds

| Claim | Result |
| --- | --- |
| Methods can depend on the store | Yes. Inherent `impl` blocks with a stricter bound already do this: `SessionStore` at `src/services/identity/sign_in_manager.rs:361`, `SecurityTokenStore` and `TwoFactorStore` at `identity_manager.rs:718` and `:1040` |
| Object safety | No issue. The store traits return `impl Future`, so they are not `dyn`-compatible today either |
| `T*Manager` traits | Leave them alone. A new required method breaks implementors |
| Custom stores compile unchanged | Yes, with a separate trait and no blanket impl |
| New inherent methods and root exports | Accepted as minor changes in Rust. A downstream extension trait with the same method name would be shadowed. I found no clash inside the crate |
| Managers | The split is right: what takes a session goes on `SignInManager`, the rest on `IdentityManager` |
| No migration needed | Holds. `user_logins(user_id)` is indexed on all three. The keys of `user_tokens` and `user_recovery_codes` start with `user_id`, and `user_totp` is keyed by it. All foreign keys cascade |
| First statement is the `UPDATE` of the user | Right, and essential on each database: see NEW-4 |

## Findings: required changes

### NEW-1: The supertrait is too weak
- **Severity:** medium (design does not compile as written)
- **Where:** `docs/external-logins-design.md:32`
- **Preconditions:** none
- **Evidence:** link and unlink need `require_proof_and_password`, which exists only for `TStore: SessionStore` (`sign_in_manager.rs:361-365`, `:782`). The reset needs `find_token_owner` and `PasswordReset` from `SecurityTokenStore` (`identity_manager.rs:835-870`).
- **Consequence:** with `UserAccountStore` as supertrait, every method needs a second bound, and the trait's contract speaks of live sessions that its supertrait does not know.
- **Fix:** `ExternalAccountStore<TId>: SessionStore<TId>`, as `TwoFactorStore` does. Do not require `TwoFactorStore`. Say in the contract that a store which keeps authenticators and recovery codes deletes those too.

### NEW-2: `LastSignInMethod` can never be returned
- **Severity:** medium (permanent public API that no path reaches)
- **Where:** `docs/external-logins-design.md:14`, `:28`
- **Preconditions:** none
- **Evidence:** unlinking asks for the password. An account without one gets `PasswordMismatch` (`sign_in_manager.rs:552-554`). Removing a password renews the security stamp (`identity_manager.rs:1262-1265`), and the transaction requires the old stamp. So whoever gets as far as unlinking has a password, and the login is never the last way in.
- **Consequence:** a dead error variant with a promised code, a web status and a check that no test can trigger.
- **Fix:** drop the error and the check. State that **the password requirement is the guard**. This covers unlinking only: `remove_login` and `remove_password` stay unguarded, so RT-T09-8 stays documented for them. Milestone 2 can add the error when it allows unlinking without a password, because the enum is `#[non_exhaustive]`.

### NEW-3: The store contract is missing, and unique violations need it
- **Severity:** medium
- **Where:** `docs/external-logins-design.md:32`, `:42`
- **Preconditions:** two requests for one identity
- **Evidence:** the design lists manager methods only. A manager sees a generic store error and cannot tell a duplicate from an outage (API-1 in `docs/architecture.md`). "Roll back, then read whose it is" also has a third answer: nobody's, if the login was removed in between.
- **Consequence:** the implementer has to invent a permanent trait, and a harmless race becomes a 500.
- **Fix:** use the signatures below. The store returns the outcome as a value. Inside the transaction, look for the login first and insert only if there is none. After a unique violation, roll back and read again. If nobody has it, run the transaction again, at most 3 times, then return the error.

### NEW-4: The transaction rules are incomplete
- **Severity:** medium
- **Where:** `docs/external-logins-design.md:35-44`
- **Preconditions:** simultaneous requests
- **Evidence and fix:** write these rules into the design:
  1. **No `SELECT` before the `UPDATE` of the user.** On MySQL RR, the first plain `SELECT` fixes the snapshot, so a login linked while waiting would be missed. On SQLite, `sqlx` starts with a plain `BEGIN` (`sqlx-core-0.9.1/src/transaction.rs:284`), and turning a read into a write can fail with "busy". Look up by address before the transaction.
  2. **`user_totp`: `SELECT` first, delete only if there is a row.** "In the order of `remove_two_factor`" would copy the blind `DELETE` at `two_factor_store.rs:487`. Most recovered users have no authenticator, so on MySQL it would lock the gap and make other users' enrolments wait. `.claude/rules/database.md` forbids this.
  3. **Unlink: `SELECT` the login before deleting it**, for the same reason. If there is none, roll back, so that the stamps stay.
  4. **The real order today is** user, `user_totp`, `security_tokens`, recovery codes (`two_factor_store.rs:482-504`). The design has the last two the other way round. I found no deadlock from that, because both transactions lock the user first, but use one order: user, `user_totp`, `security_tokens`, recovery codes, `user_logins`, `user_tokens`.
  5. **Insert the login last**, so that no later step can undo it while others wait for that key.
  6. **Storing a token must be an upsert**, because plain `set_token` does not lock the user first. `bulk_upsert` runs on the pool, so `insert_statement`, `upsert_clause` and `upsert_error` in `base_store.rs` have to become `pub(super)`.

### NEW-5: `give_back` and `take_over_unconfirmed` leave decisions open
- **Severity:** medium
- **Where:** `docs/external-logins-design.md:19-20`
- **Preconditions:** a busy attacker, or two callbacks at once
- **Evidence:** the design does not say what the `UPDATE` checks, whether the address is confirmed afterwards, which user is returned, or which error an identity that is already linked gives.
- **Consequence:** with a stamp condition, a thief who keeps changing the account could make recovery fail each time. Reading the user after the commit could return a state that someone else has changed since.
- **Fix:**
  - **Recovery** matches the user ID only, and ignores stamps and lockout. It always sets `email_confirmed = FALSE`, which also avoids a `CASE` that MySQL would evaluate from left to right. The README already has the owner confirm the address.
  - **Claiming** matches ID, normalized address, `email_confirmed = FALSE` and no administrator's lockout.
  - Both `SELECT` the user in the same transaction, after the `UPDATE`, and return that.
  - Claim errors: `UserNotFound`; `NotAllowed` if confirmed; `LockedOut`; `ConcurrencyFailure` if the store refuses, including an identity linked meanwhile. The host then looks the identity up again.

### NEW-6: Unlinking signs the user out, and its return type makes that permanent
- **Severity:** low
- **Where:** `docs/external-logins-design.md:14`
- **Preconditions:** none
- **Evidence:** new stamps end every session. `change_password`, `change_email` and `TwoFactorManager::disable` keep the current one and return a new token (`session_store.rs:370-417`).
- **Consequence:** the user is thrown out of the settings page after giving the password and second factor, and `bool` cannot be changed later.
- **Fix:** return `Option<SecretToken>`: the new token of this session, or `None` if the user has no such login and nothing changed. All other sessions end.

### NEW-7: Two claims are too strong
- **Severity:** low
- **Where:** `docs/external-logins-design.md:29`, `:43`
- **Preconditions:** a lost connection, or a host that mixes old and new methods
- **Evidence and fix:**
  - "On any error nothing has changed" is wrong if the connection is lost during the commit. Say: all or nothing, and after a store error look again.
  - Plain `add_login` is unsafe on **all** databases, not only PostgreSQL. On MySQL it waits for the user row, but then inserts without checking a stamp. Mixing it with the new link method for the same user and identity can also deadlock on MySQL: one holds the login and wants the user, the other the reverse.
  - New rule for the documentation: the methods work on the crate's own tables. A host with `SqlUserAccountStore` and a `UserLoginStore` of its own would get "success" while its logins stay.

### NEW-8: Names are permanent and uneven
- **Severity:** low
- **Where:** `docs/external-logins-design.md:13-22`
- **Preconditions:** none
- **Evidence:** the crate says "login" (`UserLogin`, `find_by_login`) and marks administrator methods with `_without_proof`. `ExternalKey` sounds like a cryptographic key, "take over" is the word for the attack, and `_and_unlink` hides that stored tokens go too.
- **Fix:**

| Design | Use |
| --- | --- |
| `ExternalKey` | `ExternalLogin<'a>` |
| `find_external_user` | `find_by_external_login` |
| `reset_password_and_unlink` | `reset_password_and_remove_logins` |
| `give_back` | `recover_account_without_proof` |
| `take_over_unconfirmed` | `claim_unconfirmed_account` |

`link_external_login`, `unlink_external_login`, `store_external_token` and `LinkOutcome` are fine.

## Corrected signatures

**Core**, in a new `src/core/abstractions/public/external_account_store.rs`. Export `ExternalLogin` and `LinkOutcome` from the root.

```rust
type StoreError<TId, S> = <S as Repository<UserAccount<TId>>>::Error;

/// An identity that the provider has just proved. No user ID, no `Deserialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExternalLogin<'a> {
	pub provider: &'a str,
	pub key: &'a str,
	pub display_name: &'a str,
}
impl<'a> ExternalLogin<'a> {
	#[must_use]
	pub const fn new(provider: &'a str, key: &'a str) -> Self; // display_name = provider
	#[must_use]
	pub const fn with_display_name(self, display_name: &'a str) -> Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[must_use]
pub enum LinkOutcome { Linked, AlreadyLinked, LinkedToSomeoneElse }

pub trait ExternalAccountStore<TId: IdentityId>: SessionStore<TId> {
	fn find_user_by_external_login(
		&self, provider: &str, key: &str,
	) -> impl Future<Output = Result<Option<UserAccount<TId>>, StoreError<TId, Self>>> + Send;

	/// `None`: the session is not live, the stamp is old, or the address is unconfirmed.
	fn link_login_in_session(
		&self, link: SessionLoginLink<'_, TId>,
	) -> impl Future<Output = Result<Option<LinkOutcome>, StoreError<TId, Self>>> + Send;

	/// `None`: the session is not live. `Some(false)`: no such login. Both change nothing.
	fn unlink_login_in_session(
		&self, removal: SessionLoginRemoval<'_, TId>,
	) -> impl Future<Output = Result<Option<bool>, StoreError<TId, Self>>> + Send;

	/// `false`: the session is not live.
	fn store_token_in_session(
		&self, token: SessionUserToken<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// `SecurityTokenStore::reset_password`, and deletes logins and stored tokens.
	fn reset_password_and_remove_logins(
		&self, reset: PasswordReset<'_, TId>,
	) -> impl Future<Output = Result<bool, StoreError<TId, Self>>> + Send;

	/// `None`: no such user. Fails if another user has the address.
	fn recover_account(
		&self, recovery: AccountRecovery<'_, TId>,
	) -> impl Future<Output = Result<Option<UserAccount<TId>>, StoreError<TId, Self>>> + Send;

	/// `None`: no longer this unconfirmed address, locked, or the identity is linked.
	fn claim_unconfirmed_account(
		&self, claim: AccountClaim<'_, TId>,
	) -> impl Future<Output = Result<Option<UserAccount<TId>>, StoreError<TId, Self>>> + Send;
}
```

Parameter structs: all `#[non_exhaustive]`, `Clone + Copy`, with a `new(...)` and a `Debug` that hides hashes, stamps and values, as in `session_store.rs`. Each has `user_id: &'a TId` and `now: i64`, plus:

| Struct | Further fields (`&'a str` unless stated) |
| --- | --- |
| `SessionLoginLink` | `security_stamp`, `session_hash`, `login: ExternalLogin<'a>` |
| `SessionLoginRemoval` | `old_security_stamp`, `old_token_hash`, `new_token_hash`, `security_stamp`, `concurrency_stamp`, `provider`, `key` |
| `SessionUserToken` | `security_stamp`, `session_hash`, `provider`, `name`, `value` |
| `AccountRecovery` | `email`, `normalized_email`, `security_stamp`, `concurrency_stamp` |
| `AccountClaim` | `normalized_email`, `login: ExternalLogin<'a>`, `security_stamp`, `concurrency_stamp` |

**Managers**, inherent methods, in blocks with `TStore: ExternalAccountStore<TId>`. `E` is `StoreError<TId, TStore>`.

```rust
// SignInManager
pub async fn link_external_login(&self, session: &str, password: &str, login: ExternalLogin<'_>)
	-> Result<LinkOutcome, IdentityError<E>>;
pub async fn unlink_external_login(&self, session: &str, password: &str, provider: &str, key: &str)
	-> Result<Option<SecretToken>, IdentityError<E>>;
pub async fn store_external_token(&self, session: &str, provider: &str, name: &str, value: &str)
	-> Result<(), IdentityError<E>>;

// IdentityManager
pub async fn find_by_external_login(&self, provider: &str, key: &str)
	-> Result<Option<UserAccount<TId>>, IdentityError<E>>;
pub async fn reset_password_and_remove_logins(&self, user: &mut UserAccount<TId>, token: &str, new_password: &str)
	-> Result<(), IdentityError<E>>;
pub async fn recover_account_without_proof(&self, user_id: &TId, checked_email: &str)
	-> Result<UserAccount<TId>, IdentityError<E>>;
pub async fn claim_unconfirmed_account(&self, proved_email: &str, login: ExternalLogin<'_>)
	-> Result<UserAccount<TId>, IdentityError<E>>;
```

- Link and unlink call `require_proof_and_password(session, password, true)`.
- Link then returns `NotAllowed` if the address is unconfirmed. The store checks that again, and its `None` becomes `InvalidToken`.
- Recovery turns a store error into `DuplicateEmail` through `duplicate_or`, with the new `normalized_email` set in the copy it passes.

## Locks against existing transactions

| Existing operation | Against the new ones |
| --- | --- |
| `renew_session`, `change_*_in_session`, `confirm_contact`, `TwoFactorStore` transactions | User first in all of them, so they wait for each other. No cycle found |
| `revoke_tokens`, `revoke_token`, `delete_expired_tokens` | They lock only tokens. The new ones hold one token row and then need nothing from that table. No cycle found |
| Deleting a user | User first, then cascades. No cycle found |
| Two users linking the same identity | The second waits for the first, then gets a unique violation |
| Plain `add_login` or `set_token` for the same user and key, on MySQL | **Can deadlock**: see NEW-7 |
| Changing the address, on MySQL | The unique index on `normalized_email` can lock a gap in rare cases, as `change_email` can today |

With PostgreSQL set to `REPEATABLE READ`, a race should end in a serialization error, so it fails closed. That matches the existing advice to keep the defaults.

## What to leave out, and the order

**Leave out:**
- `remove_external_logins`: no README flow needs it once the reset removes the logins. It can be added to the manager later. A later required store method would break the trait, but the recovery statements can be shared now.
- `LastSignInMethod`: see NEW-2.
- `store_external_token` is the next candidate, but without it RT-T09-22 stays open.

**Order**, each with the pausing tests from `tests/contract/external_logins.rs` on all three databases:
1. Trait, shared SQL helpers, `reset_password_and_remove_logins`, `find_by_external_login`.
2. `recover_account_without_proof`.
3. `ExternalLogin`, `LinkOutcome`, `link_external_login`.
4. `unlink_external_login`.
5. `claim_unconfirmed_account`.
6. `store_external_token`.
7. Replace `Accounts` in the README and update the documentation of `add_login`, `remove_login`, `reset_password` and `confirm_email_without_proof`. Keep `Accounts` and its tests until then.

All required trait methods must be in before 0.1.0: `src/lib.rs:85-86` promises new ones only in breaking versions.

## Conflicts with `docs/oauth-oidc-design.md`

The design names one conflict. I found these:

| Line | Says | Conflict |
| --- | --- | --- |
| 131 | A later reset keeps logins | The known one. RT-T09-10 decided otherwise |
| 110, 187 | Address in use: no link. No path links by email | `claim_unconfirmed_account` finds the account by address. Limit both lines to **confirmed** addresses |
| 130, 188 | The first confirmation removes earlier logins | `confirm_email` removes none, and this design does not change that. **For the Product Owner** |
| 121 | Guarded `unlink` is on `ExternalLoginManager` | It is on `SignInManager` now. `remove_password` stays for milestone 2 |
| 37, 119, 120 | A fresh proof is enough | This design also needs the password. Users without one cannot link or unlink until milestone 2. `session-security-design.md:84` lets them prove themselves at the provider |
| 122 | Unlinking ends all sessions | With NEW-6, all but the current one |
| 109 | `create_external_user` in one transaction | Not covered here, and it cannot join this trait later without a break. Give it a trait in milestone 2, with the login attempts |
| 83 | `ExternalIdentity` | Should convert into `ExternalLogin` |
| 21, 156 | `remove_login` has no owner check and will change | Outdated: it takes the user ID already |

The planned manager can otherwise use the store trait: the password check is in the manager, not in the store.

## Optional

- Repeat a whole transaction after a deadlock, as `set_token` does.
- Document that after `ProofRequired` the host calls `confirm_password` or `confirm_identity` and continues with the new token. A session from plain `create_session` always needs this, because its time of proof is unknown.
- Say that unlinking keeps stored tokens of that provider.
- Say that registration through a provider is not covered before milestone 2.

## Not tested

- **No build:** the signatures, the bounds of the `BaseStore` impl and each backend alone were not compiled.
- **No database run:** every statement on deadlocks, gap locks and snapshots is from reading. The pausing tests have to confirm them, above all NEW-4 on MySQL.
- MariaDB, non-default isolation levels, and `found_rows` turned off.
- Semver was judged by the rules, not with `cargo-semver-checks`.
- I read only the headings of the fourth T-09 report, and did not open the first three. For the findings I relied on the log.

## Proposed lessons

- Before adding an error, show one path that returns it. Evidence: `LastSignInMethod` is unreachable behind the password check. Belongs in: `.claude/rules/rust.md`
- In a transaction, the first statement is the `UPDATE` that locks the user, with no `SELECT` before it. Evidence: NEW-4, rule 1. Belongs in: `.claude/rules/database.md`, once a test on MySQL has confirmed it
