**Above Low: one High finding (NEW-1) and five Medium ones (NEW-2 to NEW-6).** NEW-1 is also in the present README code: `take_over_unconfirmed` turns two factors into one mailbox. The Product Owner should hear about it now.

# Design "external logins in single steps": security review before implementation

- **Date:** 2027-01-02
- **Commit:** `1e5f7a960fde646eef949ad04431139985f8e86f` in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/merge2`. `docs/external-logins-design.md` is untracked there and identical to the copy in the repository (RUN `diff`).
- **Scope:** the design, the README section "External logins", the managers, all stores in `src/infra/stores`, the migrations, `identity_error.rs` and `web/error.rs`. SQLite, PostgreSQL and MySQL by reading only.
- **Log:** the log in merge2 stops before RT-T09-10. I took the meaning of RT-T09-10 to -23 from the repository's `docs/security/red-team/REMEDIATION_LOG.md`.
- **Verdict:** The core idea is right: one transaction that updates the user row first. It does close the orders that broke rounds 1 to 3 between the new methods. Built as written, it would still need a fourth round, because of NEW-1 to NEW-6.

**Everything below is READ unless marked RUN.** Nothing was built or executed. Statements about database locking combine the SQL I read with general knowledge of each engine, and the tests below have to prove them.

"Design:NN" is a line of `docs/external-logins-design.md`. Other paths are relative to merge2.

## Findings: required changes

### NEW-1: `take_over_unconfirmed` removes a second factor for whoever controls the mailbox

- **Severity:** High (skips a factor, with a realistic precondition). Confidence high.
- **Where:** Design:19-20 ("The same": remove second factor and codes). Present code: `README.md:639`, called from `README.md:671`. A test expects it: `tests/contract/external_logins.rs:1261`.
- **Preconditions:** The victim has two-factor on and an unconfirmed address. The attacker controls the mailbox, or an identity at a trusted provider that proves the address.
- **Attack:** The attacker signs in through the provider. The host finds an unconfirmed account and calls the method. The authenticator is deleted, the attacker's identity is linked, and no code was ever asked for. A reset by mail would have stopped at the second factor.
- **Evidence:**
  - Unconfirmed is the normal state by default: `require_confirmed_email` is off, and `begin_enrollment` (`two_factor_manager.rs:409`) does not ask for a confirmed address.
  - The crate forbids this elsewhere: "Never offer it by mail: that would turn two factors into one mailbox" (`identity_manager.rs:1051`).
- **Fix:** Put `two_factor_enabled = FALSE` into the condition of the first `UPDATE`, and answer `NotAllowed`. Delete a pending `user_totp` row all the same. Correct the README and the test now.
- **Price:** a squatter who turned two-factor on forces an administrator to help. That is already accepted for resets (RT-T09-15).

### NEW-2: The safe reset is the optional one

- **Severity:** Medium (an API that most hosts would use unsafely).
- **Where:** Design:17 and :54; `identity_manager.rs:829`.
- **Preconditions:** A host with external logins calls `reset_password`, the older and more obvious name. Or the owner recovers with `change_password`.
- **Attack:** RT-T09-1 and RT-T09-10 unchanged: the thief's or squatter's login still signs in afterwards. The first report showed it for `change_password` too, and the design does not mention that path.
- **Fix (for the Product Owner, before 0.1.0):** let `reset_password` of the SQL store delete logins and stored tokens in its own transaction. Give the other behaviour a name that says so, such as `reset_password_keeping_external_logins`.
  - If that is refused, the first line of the documentation of `reset_password` has to name the other method.
  - In both cases, the README's "After a theft" has to say: after `change_password`, call `remove_external_logins`.

### NEW-3: A plain `add_login` or `set_token` survives a recovery on all three databases, not only on PostgreSQL

- **Severity:** Medium.
- **Where:** Design:43; `user_login_store.rs:93`, `user_token_store.rs:96`, `base_store.rs:377`.
- **Preconditions:** Any code path still uses the old methods. NEW-9 and NEW-10 show two that the design forces.
- **Attack:** The thief's request has passed its session check and waits before the insert. The owner recovers. The insert then lands.

| Database | What the plain insert does during a recovery |
| --- | --- |
| PostgreSQL | The foreign key check does not conflict with an `UPDATE` of other columns. It commits in the middle, and a list of keys read before does not contain it |
| MySQL | The foreign key check waits for the user row, **then inserts after the commit** |
| SQLite | Waits for the write lock, **then inserts after the commit** |

- **Why it matters:** The design's sentence reads as if waiting made MySQL and SQLite safe. `set_token` even repeats itself up to 10 times after a deadlock.
- **Fix:** Say "on every database" in the design and at `add_login`, `set_token` and the `Repository` methods of both entities. I recommend `#[deprecated]` or a `_without_proof` name as well. That touches public API, so ask.

### NEW-4: A `SELECT` before the lock would bring the race back

- **Severity:** Medium if built that way. The design does not forbid it, and `take_over_unconfirmed(email, …)` invites it.
- **Where:** Design:5, :20 and :35-41; `transaction.rs:32` (a plain `BEGIN`).
- **Attack:** The method looks up the user by address inside the transaction, then waits for the row while a login is being added.
  - **MySQL, `REPEATABLE READ`:** the first plain `SELECT` fixes the snapshot. The later list of keys misses the login, and it stays.
  - **SQLite:** a transaction that reads first can fail at once with "busy" instead of waiting.
- **Fix:** Write these rules into the design:
  1. Look up the ID before the transaction.
  2. **The first statement is the `UPDATE` of the user, and it repeats every condition:** ID, `normalized_email`, `email_confirmed = FALSE`, `two_factor_enabled = FALSE`.
  3. List the keys only after it.
  4. Build the returned user from a `SELECT` inside the same transaction, never after the commit. Otherwise `take_over_unconfirmed` or `give_back` can return the state after someone else's change, with its valid stamp, and the host starts a session or sends a reset for that. This is RT-T09-20 again.

### NEW-5: Roles and claims go to whoever takes the account over

- **Severity:** Medium.
- **Where:** Design:19-20 do not mention them. `README.md:723` only says to check them. Every request reads them (`authorization_store.rs:83`).
- **Preconditions:** An account with an unconfirmed address has a role or claim. Its user mistyped the address, or never confirmed it.
- **Attack:** The real owner of that mailbox arrives through a provider and gets the account with its administrator role. The other direction: a squatter sets a claim that the host lets users choose, such as an organization, and the victim then works inside the squatter's organization.
- **Fix:** `take_over_unconfirmed` refuses with `NotAllowed` if the user has any role or claim, checked after the lock.
  - Refusing is better than deleting. An owner who never confirmed the address would otherwise lose their own roles, and can still use a reset by mail, confirm and link.
  - `give_back` should leave roles and claims alone, because they were normally the owner's. Its documentation has to tell the administrator to review them, the user name, and API keys or data of the host.
  - **Remaining:** `add_to_role` and `add_claim` are plain inserts too, so one can land just after the check.

### NEW-6: Linking can be finished for an identity that the user did not choose

- **Severity:** Medium. Host duty, but Design:48 leaves it out of the rules that stay.
- **Where:** Design:13 and :48; `docs/oauth-oidc-design.md`, security requirements 2 and 6.
- **Preconditions:** The host does not bind the provider's answer to the browser and session that started linking.
- **Attack:** The attacker starts linking, stops at their own callback address, and gets the victim's browser to open it. The host asks the victim for the password "to finish linking". The victim types it, and the attacker's identity is linked. The password does not stop this, because the victim supplies it.
- **Fix:** Add to the rules for hosts: `state` and PKCE bound to the browser, the identity kept on the server under the **session ID** that started linking, and a page that shows which identity is about to be linked.

### NEW-7: `LastSignInMethod` can never happen, and the real gap stays open

- **Severity:** Low (availability).
- **Where:** Design:14, :24 and :28; `sign_in_manager.rs:553`; `identity_manager.rs:1258`.
- **Evidence:** Unlinking demands the current password, and an account without one gets `PasswordMismatch`. So whoever passes the proof has a password, and the login is never the last way in. What can remove the last way in is `remove_password`, which the design does not touch. RT-T09-8 therefore stays open.
- **Fix:** Add a guarded removal of the password: session, proof, lock, and refuse if no login is left. Use the new error there. Or drop the error and call RT-T09-8 a host duty. Also say that users without a password set one by a reset by mail first, which removes their logins.

### NEW-8: `unlink_external_login` does not say what happens to the caller's session

- **Severity:** Low.
- **Where:** Design:14 returns only `bool`; compare `change_email` (`sign_in_manager.rs:824`), which returns a new token.
- **Attack:** New stamps end every session, unless the caller's is carried over. If it is carried over **with the same token**, a stolen copy of that token survives the unlinking.
- **Fix:** Either end every session and say so, or carry this one over with a new token and return it. `Ok(false)` must change nothing, stamps included, and the documentation must say that nothing was removed. An ignored `false` is RT-T09-21 again.

### NEW-9: No method creates a user from an external identity

- **Severity:** Low by itself, but it keeps `add_login` in every host.
- **Where:** The design has no such method. `create` demands a password (`identity_manager.rs:1138`), and `link_external_login` demands a session, a password and a confirmed address. `docs/oauth-oidc-design.md` already names `create_external_user`.
- **Effect:** For the most common case, a new user, hosts must invent a password and call the unsafe `add_login`. The invented password also makes `has_password` wrong.
- **Fix:** Add `create_external_user`: user without a password and login in one transaction, with the address unconfirmed unless the host says that the provider verified it. Otherwise state that it is out of scope, and show the steps.

### NEW-10: `store_external_token` needs only a session, and background jobs have no safe method

- **Severity:** Low (depends on what the host does with the token). Confidence medium.
- **Where:** Design:15 and :49; `user_token_store.rs:96`.
- **Attack 1:** A stolen session without the password stores the thief's token for a service. The host then sends the owner's data to the thief's account there. This survives `change_password` and `revoke_sessions`.
- **Attack 2:** A job read a token, the recovery deletes it, and the job's `set_token` inserts it again (RT-T09-22).
- **Fix:**
  - Ask for the same proof as linking when a token is stored or replaced, or take the tokens in the link call.
  - Add a renewal for jobs that changes the value only where the old value still matches, and never inserts.
  - **On MySQL, compare the value with a binary collation:** `value` is `TEXT` without one (`migrations/mysql/20260101000000…:64`), and migration `20261225000301` changed only the other two columns.

### NEW-11: `give_back` leaves several states open

- **Severity:** Low each.
- **Where:** Design:19, :27 and :29.
- **Fix:** Specify all of these:
  - **Phone number:** the thief's or squatter's confirmed number stays. A host that sends resets by text message lets them back in. Clear number and flag in the same `UPDATE`, also in `take_over_unconfirmed`.
  - **`email_confirmed`:** set it to false in `give_back`, also if the address is unchanged. An administrator's word proves no mailbox.
  - **Administrator's lockout:** `give_back` must work while the user is locked and leave the lockout in place, so it cannot use `push_current_user` (`session_store.rs:79`). `take_over_unconfirmed` must refuse a locked user.
  - **`DuplicateEmail`:** a thief can register a second account with the owner's old address, and every `give_back` then fails. "Nothing has changed" means here that **the thief stays in**. Tell administrators to lock the account first (`set_lockout_end`), then give it back, lift the lockout, and send the reset.
  - **Second factor:** delete `user_totp` and the codes even if `two_factor_enabled` is false, since a pending secret may be there.

### NEW-12: Three methods without any proof have harmless names

- **Severity:** Low.
- **Where:** Design:18-20.
- **Attack:** A handler passes an ID and an address from the request to `give_back`, and the caller then resets the password by mail. `remove_external_logins(&user_id)` looks like the method for a "disconnect" button.
- **Fix:** Follow the crate's own convention (`confirm_email_without_proof`, `disable_two_factor_without_proof`):
  - `give_back_without_proof`
  - `remove_external_logins_without_proof`
  - `take_over_unconfirmed_trusting_provider`

  The first line of each says who may call it. For the last one: only after a provider that **verifies** addresses. Some let their users write any address into that field, and by default most accounts are unconfirmed.

### NEW-13: Conditions inside the transactions that the design leaves out

- **Severity:** Low.
- **Fix:** Specify:
  - **Confirmed address:** check it in the locking `UPDATE`, not in the copy from the session. `set_email` with the same address removes the flag without a new security stamp (`identity_manager.rs:360` and :1357).
  - **Stamp:** use the one read together with the hash that was checked, so that a password change in between refuses.
  - **Session:** check it with an `UPDATE` that changes nothing, as `confirm_email_in_session` does (`session_store.rs:419`), so that it waits for a sign-out.
  - **Identity that is taken:** map the unique violation in `take_over_unconfirmed` too. The design names no error for it. `ConcurrencyFailure` fits: start again with `find_external_user`. Tell it apart from a foreign key violation.
  - **Login gone after the rollback:** when the code then reads whose login it is, it may no longer exist. Answer `ConcurrencyFailure`, never `AlreadyLinked`.
  - **Null characters:** `has_null` in every new store method (RT-T09-6, -16).

## Findings: recommended

### NEW-14: Smaller hardening

- **Severity:** Informational, except where noted.
- **Where:** Design:13-23, :32 and :35-41.
- **Preconditions:** named in each point.
- **Evidence:** READ.
- **Fix:**
  1. **Refuse an empty provider or key in `ExternalKey::new` (Low).** With `sub.unwrap_or_default()`, every user without that field would share one identity, and the second one signs in as the first.
  2. Mark `LinkOutcome` as `#[must_use]`. Otherwise a host can report "linked" for `LinkedToSomeoneElse`.
  3. Repeat the whole transaction after a deadlock, as `delete_tokens` does. A recovery should not fail because a thief is busy.
  4. Let unlinking also delete the stored tokens of that provider, if no other login of it is left.
  5. Return how many logins and tokens a reset removed. A host with its own `UserLoginStore` or other tables would otherwise not notice that **the recovery emptied the wrong tables (Low)**. Document that limit at the trait.
  6. Limit stored tokens per user. MySQL deletes them one by one while it holds the user row.
  7. **Limit wrong passwords per user as well (Low, exists today).** Each session allows five, and they do not count towards the lockout (`sign_in_manager.rs:546`). Whoever holds a linked identity can start any number of sessions, and so guess without end.
  8. Add an `AuthMethod` for external sign-in, to settle RT-T09-4.
  9. Tell hosts not to load a user by the ID of a `Principal` before a change. The middleware checked the session earlier, so after a recovery the reload gives a fresh stamp, and the thief's `set_email` or `set_phone_number` lands. Use `find_recently_authenticated_user`.

## Which existing writes can land after a recovery

This assumes that the recovery renews **both** stamps in its first statement. The answer is the same on the three databases.

| Write | After a recovery |
| --- | --- |
| `create_session`, `start_challenge`, `issue_token` | The row can be inserted, but carries the old stamp and is dead (`session_store.rs:260`, `security_token_store.rs:121` and :20) |
| `complete_sign_in` with a code, `confirm_password`, `change_password`, `change_email`, `confirm_email_change` in a session | Refused: they lock the user with the old stamp |
| `set_email`, `set_password`, `add_password`, `set_user_name`, `update`, `confirm_*_without_proof` | Refused for a copy from before (`user_account_store.rs:162`). **Lands if the host loads the user again** (NEW-14, point 9) |
| `begin_enrollment`, `confirm_enrollment`, new recovery codes, `disable` | Refused |
| A code or recovery code being used, hash upgrade | Changes nothing: the row or the old hash is gone |
| Reset or confirmation by mail | Refused, because the token has the old stamp |
| **`add_login`, `set_token`, `add_claim`, `add_to_role`** | **Lands** (NEW-3, NEW-5) |
| **`Repository::update` and `bulk_upsert` on a store** | **Lands**. On `UserAccount`, `update` writes back the old hash and stamps. Documented as unchecked |

## Proof, lockout and what the answers reveal

- **Same proof as `change_email`:** yes, if both use `require_proof_and_password(…, true)` (`sign_in_manager.rs:782`). Wrong passwords count before the check, and five end the session. Strangers cannot cause that.
- **Lockout:** an administrator's refuses, an automatic one does not. That is right.
- **Users without a password:** a stolen session cannot link for them, which is good. They cannot unlink either (NEW-7).
- **`LinkedToSomeoneElse`:** no leak if the key was really proved, because its holder could simply sign in with it. Keep it without a user ID, and return it only after the session and password were accepted. With a key from a request it would tell who has an account.
- **`LastSignInMethod`:** concerns only the caller's own account. It needs an arm in `code()` and in `web/error.rs`. Both matches have no `_` arm, so the compiler asks for them. 409 fits.
- **`take_over_unconfirmed`:** `USER_NOT_FOUND` and `NOT_ALLOWED` tell whether an address has an account and whether it is confirmed. Harmless for a proved address, a leak with a provider that does not verify. Tell hosts to give one answer for both.
- **Store errors:** a unique violation on PostgreSQL can contain the key or address. Map it, and never pass on its text. `INTERNAL_ERROR` itself reveals nothing.

## RT-T09-1 to -23

"Ruled out" means by the design with the required changes above, for hosts that use only the new methods.

| ID | Result | Remark |
| --- | --- | --- |
| 1 | Partly | Linking: ruled out. Recovery: only with the new reset (NEW-2). `add_login` stays (NEW-3) |
| 2 | Partly | Ruled out through `take_over_unconfirmed`. `confirm_email_without_proof` stays with the host |
| 3 | Ruled out by unlink | Plain `remove_login` still ends no session |
| 4 | Left to the host | NEW-14, point 8 |
| 5 | Partly | `ExternalKey` cannot be deserialized, `UserLogin` still can |
| 6 | Not addressed | New methods need the null check (NEW-13) |
| 7 | Not addressed | Makes NEW-13 necessary |
| 8 | **Not ruled out, although the design says so** | NEW-7 |
| 9 | Not addressed | Longer transactions fail more often with stricter isolation, but change nothing then |
| 10 | Only if the host calls the new reset | NEW-2 |
| 11 | Ruled out | The join returns the old stamp. Plain `remove_login` reopens it |
| 12 | Ruled out by `give_back` | `remove_external_logins` leaves the password: document |
| 13 | Ruled out | If NEW-4 is followed |
| 14 | Ruled out for the address | Phone number: NEW-11 |
| 15 | `give_back`: ruled out. Reset: left to an administrator | For `take_over_unconfirmed`, refusing is right (NEW-1) |
| 16 | Not addressed | As 6 |
| 17 | Ruled out | |
| 18 | Not addressed | An owner whose address counts as unconfirmed again is still emptied. NEW-1 and NEW-5 reduce the damage |
| 19 | Ruled out | By `AlreadyLinked`, one transaction, and the address in the condition |
| 20 | Ruled out | If the returned user is read inside the transaction (NEW-4), and the host mails to exactly that user |
| 21 | Ruled out | Provider and key only. An ignored `false` stays possible |
| 22 | Partly | Ruled out with a session, not for jobs (NEW-10) |
| 23 | Ruled out | The exception for confirmed, empty accounts must then go |

## Attacks that need a test

On the three databases, with and without `mfa` where it matters.

**Pausing.** Each pair in both directions, at every wait:

| One side | Other side |
| --- | --- |
| Reset, `remove_external_logins`, `give_back`, `take_over_unconfirmed`, unlink | Link; store a token; renew a token; sign-in by provider, with and without a code; `change_email`; `confirm_email_change`; `begin_enrollment` and `confirm_enrollment`; `change_password`; an old reset or confirmation mail; something new begun in the gap |
| Link | Sign-out, `revoke_sessions`, an administrator's lockout, `set_email` with the same address |
| `take_over_unconfirmed` | The victim's click on the confirmation mail; `give_back` to another address; a second take-over; two-factor being turned on |
| Unlink | The guarded removal of the password; a second unlink of the other login |

- After each round, check **everything**: sessions, old password, logins, stored tokens, two-factor, codes, address, phone number and mail tokens.
- **Show that a pause was inside the transaction**, and that the other side really waited. `interleave` lets both go on after 300 ms, so a sweep can pass without ever testing the lock.

**Controls that must fail:**

1. Plain `add_login` and `set_token` against each recovery, **on each database** (NEW-3).
2. The old `reset_password` alone.
3. Once for each database, recorded in the log: without the lock in link, with a `SELECT` before the `UPDATE` (MySQL), without the session check, without new stamps in unlink, and with the returned user read after the commit.

**Fixed order:**

- Take-over refused, with nothing changed: two-factor on, a role, a claim, a locked user, a confirmed address, an identity that is already linked.
- `give_back`: on a locked user, with a taken address, with an unchanged confirmed address, with only a pending authenticator, and with the thief's confirmed phone number.
- Link: wrong password five times, no password, old proof, two-factor without a recent code, unconfirmed address, and an address that lost its flag after the session was read.
- Identity of someone else: right password gives `LinkedToSomeoneElse`, wrong password gives the same answer as for a free identity.
- Unlink: a stolen copy of the caller's token is dead afterwards, and `false` changes no stamp.
- Renewal of a token: after a recovery, and with a value that differs only in case (MySQL).
- Null characters, empty and too long keys in every new method, with a user that has a stamp.
- A dropped request at every wait, and a failing statement at every step: nothing changed, connection usable.
- Many users linking and recovering at once on MySQL: no deadlock reaches the caller.
- The README calls, cut out by script, as whole procedures.

## Not tested

- **Nothing was run** except searches, `diff` and git reads. The locking, snapshot and deadlock statements for MySQL, PostgreSQL and SQLite are not confirmed by a run.
- How often hosts have unconfirmed users with two-factor or roles, which decides how likely NEW-1 and NEW-5 are.
- Which providers verify addresses.
- Custom stores, custom ID types, MariaDB, several processes, timing, `cargo audit`.
- The signatures against the real trait bounds: `ExternalAccountStore: UserAccountStore` may be too little, because the methods also need sessions and two-factor.

## Proposed lessons

- **Compare every recovery with the rule for the second factor: what proves only a mailbox must not remove one.** Evidence: NEW-1 passed all earlier rounds, and a test expects it. Belongs in: `.claude/rules/security.md`.
- **Waiting for a lock is no protection unless the statement checks something after the wait.** Evidence: Design:43 names only PostgreSQL, but on MySQL and SQLite the plain insert lands after the recovery. Belongs in: `.claude/rules/database.md`.
- **In a transaction, the `UPDATE` that locks comes before any `SELECT`.** Evidence: NEW-4. Belongs in: `.claude/rules/database.md`, merged with the line on `SELECT` first and then write by the whole key, which could be read as the opposite.
- **For each new error, name one call that returns it.** Evidence: `LastSignInMethod` cannot occur. Belongs in: `.claude/rules/rust.md`.
