# Design: external logins in single steps

**Status:** final on 2 January 2027, not built yet. The Product Owner decided that day to build it before 0.1.0. It replaces the host code for external logins in the README, which had holes in three rounds: [remediation log](security/red-team/REMEDIATION_LOG.md#t-09-external-logins-and-tokens-sent-by-mail). Two reviews of the first draft are included here: [architecture](security/red-team/T10_DESIGN_ARCHITECTURE_REVIEW.md) and [security](security/red-team/T10_DESIGN_SECURITY_REVIEW.md). Statements about locks come from reading. The tests have to prove them.

**Idea:** each operation is one transaction that first updates the user row. Recovery and linking then wait for each other, and there is no order that a host can get wrong.

## Methods

Inherent methods, in blocks with `TStore: ExternalAccountStore<TId>`. `E` is the error of the store. The traits `T*Manager` stay as they are.

```rust
// SignInManager
link_external_login(&self, session: &str, password: &str, login: ExternalLogin<'_>) -> Result<LinkOutcome, IdentityError<E>>
unlink_external_login(&self, session: &str, password: &str, provider: &str, key: &str) -> Result<Option<SecretToken>, IdentityError<E>>
store_external_token(&self, session: &str, provider: &str, name: &str, value: &str) -> Result<(), IdentityError<E>>

// IdentityManager
find_by_external_login(&self, provider: &str, key: &str) -> Result<Option<UserAccount<TId>>, IdentityError<E>>
remove_external_logins_without_proof(&self, user_id: &TId) -> Result<(), IdentityError<E>>
recover_account_without_proof(&self, user_id: &TId, checked_email: &str) -> Result<UserAccount<TId>, IdentityError<E>>
claim_unconfirmed_account(&self, proved_email: &str, login: ExternalLogin<'_>) -> Result<UserAccount<TId>, IdentityError<E>>
```

| Method | In one transaction |
| --- | --- |
| Link | Lock the user with the stamp that belongs to the checked password, and only if the address is confirmed. Check that the session is live. Insert the login |
| Unlink | New stamps, delete the login, carry this session over with a **new** token. All others end. `None`: no such login, and nothing changed, stamps included |
| Store a token | Lock the user, check the session, insert or replace |
| Find | One statement with a join, so that the stamp belongs to the moment of the lookup |
| Reset | **`reset_password` itself changes:** it also deletes all logins and stored tokens. Same signature, no second method. Decided by the Product Owner on 2 January 2027, after the reviews. Users link their external accounts again after a reset |
| Remove logins | New stamps, delete all logins and stored tokens. The password stays |
| Recover | Matches the ID only, and ignores stamps and lockout. Removes password, second factor (also a pending one), codes, logins, stored tokens and the **phone number**. Sets the address, always **unconfirmed**. A lockout stays. Roles and claims stay |
| Claim | See below |

**Claim refuses** with `NotAllowed`, and changes nothing, if the address is confirmed, **two-factor is on**, or the user has **any role or claim**. It refuses with `LockedOut` if an administrator locked the user. An automatic lockout does not count, because strangers can cause it. Otherwise it empties the account like a recovery, confirms the address and inserts the login.

- **Two-factor:** a proved address must not remove a second factor. Somebody with a mailbox would get in without it.
- **Roles and claims** are refused and not deleted, because an owner who never confirmed the address would lose them. That owner can reset by mail, confirm and link.

## Types

- `ExternalLogin<'a>`: provider, key, display name. `new(provider, key) -> Option<Self>` refuses an empty part and a null character. `with_display_name`. Fields are private, with getters. No user ID, no `Deserialize`.
- `LinkOutcome`: `Linked`, `AlreadyLinked`, `LinkedToSomeoneElse`. `#[non_exhaustive]` and `#[must_use]`.
- `ExternalAccountStore<TId>: SessionStore<TId>`, a new public trait implemented for `SqlUserAccountStore`. Signatures and parameter structs as in the architecture review, plus the removal of all logins, and without a reset of its own. Existing traits get no new method. The contract of `SecurityTokenStore::reset_password` tells custom stores to delete logins and stored tokens too.

## Errors

- **No new error.** An account without a password cannot unlink, so a login is never the last way in there. RT-T09-8 stays documented for `remove_login` and `remove_password`.
- Link and unlink ask for the same proof as `change_email`. A wrong password gives the same answer whether the identity is free or not.
- Claim: `UserNotFound`, `NotAllowed`, `LockedOut`, and `ConcurrencyFailure` if the identity was linked meanwhile. Recover: `UserNotFound`, `DuplicateEmail`.
- All or nothing. After a store error, such as a connection lost during the commit, the host has to look again.

## Rules for the transactions

1. **Look up anything before the transaction. Its first statement is the `UPDATE` of the user, with every condition repeated. No `SELECT` comes before it.** Otherwise MySQL misses a login that was added while it waited, and SQLite can fail as busy.
2. **Order:** user, `user_totp`, `security_tokens`, recovery codes, `user_logins`, `user_tokens`. A login is inserted last.
3. `SELECT` the keys first, then delete each row by its whole key. Nothing to delete: no `DELETE`. This also holds for `user_totp`.
4. The session is checked by an `UPDATE` that changes nothing, so that it waits for a sign-out.
5. **The user that is returned comes from a `SELECT` in the same transaction,** never from after the commit.
6. After a unique violation: roll back, and read whose login it is. Nobody's: run the transaction again, 3 times at most. Never pass on the text of the database.
7. After a deadlock, repeat the whole transaction, with a limit, as `delete_tokens` does.
8. `has_null` in every new store method.

## Rules that stay with the host (README)

- Prove the identity at the provider. Bind `state`, PKCE and the session that started linking together, and show which identity is about to be linked.
- Claim only with a provider that **verifies** addresses, and give one answer for `UserNotFound` and `NotAllowed`.
- Recover: lock the account first if the thief is active or the address is taken. Check who the owner is, and review roles, claims, user name and API keys. Send the reset for exactly the user that was returned.
- Plain `add_login` and `set_token` can land **after** a recovery, **on every database**. Their documentation says so.
- Background jobs that renew tokens have no session. A stolen session can store a token.
- The methods work on the crate's own tables. A host with a login store of its own is not covered.

## Not now

- Creating a user from an external identity: milestone 2, in a trait of its own. Until then, the README shows the steps for a new user.
- Renewing a token from a job, a limit of stored tokens, an `AuthMethod` for external sign-in: backlog.

## Order of the work

1. Trait, shared SQL, reset, remove logins, find
2. Recover
3. Types, link
4. Unlink
5. Claim
6. Store a token
7. README and documentation. The old code and its tests stay until then

Each step comes with its tests on the three databases. The security review lists the attacks that need a test.
