# External logins in one transaction (steps 1 to 7): code review

- **Date:** 2027-01-02
- **Commit:** `218bd203650109bd9c4ebc3c1eb653dfe0892e5e` in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/merge2`, base `eac3a94`, working tree clean
- **Scope:** `git diff eac3a94`, nine commits. I read the new store and trait, the transaction macro, the changed parts of the session, token and two-factor stores, both managers, the new tests, and the diffs of README and guides. SQLite, PostgreSQL and MySQL by reading only. Store traits were compared with the tag `v0.1.0-rc.1`.
- **Verdict:** **Ready with changes** (in the agent's two-way scale: changes needed). I found no way for a stranger to get or keep access through the new methods, and no transaction that leaves half a change. Before merging: run PostgreSQL and MySQL on the final commit, fix the test probe (NEW-1), and fix the README's new-user steps (NEW-2).

**Everything below is READ.** The only commands I ran were `git`, `diff`, `grep` and file reads. Paths are relative to merge2.

## Must change before merging

| | What |
| --- | --- |
| Gate | Every test on PostgreSQL and MySQL on the final commit. The unique-violation retry is probably never reached on SQLite, because its one write lock serializes the transactions. So a SQLite pass says nothing about it |
| NEW-1 | Test probe can hang, or fail without a fault in the crate |
| NEW-2 | README `register` fails for valid addresses, and a stranger can block a person |

NEW-3 to NEW-7 are optional, though NEW-3 and NEW-4 are small and worth doing now.

## Findings

### NEW-1: The race tests can hang without limit, or report "hangs" wrongly

- **Severity:** Low (tests only, but it hides the result of the one open MySQL failure)
- **Where:** `tests/contract/external_races.rs:225-246`, `tests/mysql.rs:33-45`
- **Preconditions:** PostgreSQL or MySQL, and a slow or stalled server
- **Evidence:** READ. Two separate faults:
  1. **`locked` is read once** (line 226).
     - The first side can be paused after its `UPDATE` was sent and before the server has run it. `is_locked` then says `false`.
     - The server takes the lock afterwards, and the second side waits for it. The first side is not polled, so it never commits.
     - Line 241 needs `locked`, so the loop never leaves, and line 244 panics with "hangs" after 20 seconds.
     - `host.stored` runs several queries before this check, so it needs a stall. That fits the reported circumstances, but **I have not proved that it is the cause**.
  2. **The 20 seconds are not a limit.** They are checked only after `is_waiting` has returned. `host.stored`, `is_locked`, `is_waiting` and the final `join!` have no timeout. If Docker stops answering, the test waits forever.
- **Also:** `is_locked` takes **any** error for a lock, a pool timeout included. `is_waiting` on MySQL reads `performance_schema.data_locks`, which covers the whole server, about every 5 ms and in parallel tests. That may be slow, and I did not measure it.
- **Fix:**
  - In the loop: `locked = locked || is_locked(..).await`, with `locked` mutable.
  - Put `tokio::time::timeout` around the whole of `interleave`, and name help, attack and wait in the message.
  - In `is_locked`, accept only the lock error (MySQL 3572, PostgreSQL `55P03`) and panic on others.

**Can the crate's code hang on MySQL?** I found no unlimited wait:
- At most 3 rounds for a login that collides (4 for a recovery), each with at most 10 attempts after a deadlock.
- A lock wait ends with `innodb_lock_wait_timeout` (50 seconds by default). That is no deadlock code, so it is not repeated.
- The order is user, then session, then the rest. In `Unlink` against the listed attacks, both sides meet at the user row first.
- The test pool has 4 connections, and a round needs 3 at most.

### NEW-2: README `register` uses the address as the user name

- **Severity:** Low (availability, and example code that hosts will copy)
- **Where:** `README.md:529-542`; `src/services/identity/identity_manager.rs:1271` and `:1326`; `src/core/config.rs:199`
- **Preconditions:** default options
- **Evidence:** READ.
  - **Valid addresses fail.** `validate_email` accepts `o'brien@example.com`. User names allow only letters, digits and `-._@+`, so `create` returns `InvalidUserName`. The same goes for `/`, `&`, `!` and every letter outside ASCII.
  - **A stranger can block a person.** The stranger registers the user name `victim@example.com` with an address of their own. `claim_unconfirmed_account` then says `UserNotFound`, and `register` fails with `DuplicateUserName` every time.
  - **The password is not explained.** Nothing says that `random_password` has to be new and unguessable for each user, or that it must pass the policy. If the process stops between the two steps, a constant password opens that account until somebody claims it.
- **Fix:** create the user with a generated user name, such as a ULID. Add one sentence: a new password from a secure random source for each user, never a constant, and it has to satisfy `PasswordOptions`. Add a test with an apostrophe in the address.

### NEW-3: A recovery can answer with the raw database error

- **Severity:** Low
- **Where:** `src/infra/stores/external_account_store.rs:438-449`, `src/services/identity/identity_manager.rs:210`
- **Preconditions:** another user holds the address and gives it up at that moment
- **Evidence:** READ. `find_by_email(..).is_some()` does not look at whose address it is.
  - **Failing case:** two administrators recover Alice to the same address, which Bob still has. Call 1 collides. Bob changes his address, and call 2 succeeds. Call 1 now finds **Alice herself** and returns the unique violation. `duplicate_or` ignores the same ID, so the caller gets `Store`, a 500, for something that another try would have solved.
  - After the last collision the raw error is returned too. On MySQL its text contains the address. Rule 6 of the design forbids that, and link and claim use `too_many_collisions()` for it.
- **Fix:** `.is_some_and(|other| other.id != *recovery.user_id)`, and return `too_many_collisions()` when the tries are used up. This also makes it 3 rounds as designed: today it is 4.

### NEW-4: The collision paths of claim and recovery have no test

- **Severity:** Low
- **Where:** `src/infra/stores/external_account_store.rs:438` and `:498`; `tests/contract/external_races.rs`
- **Preconditions:** none
- **Evidence:** READ. `an_identity_goes_to_the_first_who_links_it` covers the unique violation for **link** only. `Help::Claim` against `Attack::Claim` is about one user, so the second one fails at the user row and never reaches the insert. Nothing tests a claim against a link, or two claims of different users, for the same identity. Nothing tests a recovery whose address becomes free. Without either retry, all tests would still pass.
- **Fix:** two cases with `interleave`:
  - A claim by one user against a link by another, same key. Expect exactly one owner, and `ConcurrencyFailure` or `LinkedToSomeoneElse` for the other.
  - A recovery against a user who gives up the address. Expect success or `DuplicateEmail`, never `Store`.

### NEW-5: The README does not mention two answers of a claim

- **Severity:** Informational
- **Where:** `README.md:563` and `:572`
- **Preconditions:** none
- **Evidence:** READ. The Rust documentation lists `LockedOut` and `ConcurrencyFailure`, but the README table does not. `LockedOut` also tells that an account exists, though only to somebody who has proved the address. Two simultaneous `register` calls for one person give `DuplicateUserName` or `DuplicateEmail` to one of them.
- **Fix:** "`ConcurrencyFailure`, or a `Duplicate…` from `create`: begin again with `enter`. `LockedOut`: refuse, with the same answer as `NotAllowed` if you hide who has an account."

### NEW-6: Two documents are ahead of or behind the code

- **Severity:** Informational
- **Where:** `docs/external-logins-design.md:3`, `:19`, `:29`; `docs/security-model.md`, section "External logins"
- **Preconditions:** none
- **Evidence:** READ. The design still says "not built yet" and lists `reset_password_and_remove_logins`, which the Product Owner dropped. The security model says that the tests run "on every database", while `docs/database-design.md:134` correctly marks PostgreSQL and MySQL as read only.
- **Fix:** update the status and the method in the design. Change the matrix to ✅ only after the gate run.

### NEW-7: The sweeps depend partly on luck

- **Severity:** Informational
- **Where:** `tests/contract/external_races.rs:673` and `:836`
- **Preconditions:** a busy computer
- **Evidence:** READ. A sweep starts again up to 20 times until it has seen **one** locked pause and one wait. This cannot hide a leftover: every round is checked, and `wrong` is collected over all restarts. The price is time, and a panic "never paused in a transaction" on a loaded machine. On SQLite, `is_waiting` also sleeps 40 ms each time.
- **Fix:** none needed for merging. Print the number of restarts, and measure the run time in the gate run.

## Checked, no finding

**Transactions**
- The first statement is always the `UPDATE` of the user, with every condition. No `SELECT` comes before it. Login, role and claim lookups follow the lock, so the MySQL snapshot is taken after the wait.
- Every `Undo` path drops the transaction. Errors undo it too, and on MySQL they also close the connection.
- Repeating is safe: stamps and hashes are fixed before the loop, and a deadlock has undone everything.
- **Row counts on MySQL:** `sqlx-mysql` 0.9.1 sets `FOUND_ROWS`, so a matched but unchanged row counts as 1. `lock_user` and `lock_session` need that.
- Deletes use the whole key after a lookup. `user_totp` is looked up first.
- The `EXISTS` in the reset is unchanged. It now runs inside a longer transaction, and a deadlock there is repeated.

**Managers**
- Link and unlink check proof, second factor and password before anything about the identity. A wrong password gives the same answer for a free and a taken one.
- A claim repeats address, confirmation, two-factor and lockout in the `UPDATE`, and checks roles and claims under the lock. A role that is added just after the check can still land, as the design review already says.
- **New-user steps:** after the claim, no password, session, mail token, login or pending authenticator of a stranger works. What stays is the user name and the host's own data, and the README says so.

## The author's deviations

| Deviation | Verdict |
| --- | --- |
| Claim stores the address as the provider spelled it | **Accept.** It is the safer choice: two spellings can normalize to the same value, and only this one was proved. Mail must not go to the other |
| `reset_password` reads the user after the commit, if the stamp is this reset's | **Accept.** The body is unchanged by this diff. With another stamp, the caller gets a copy that cannot start a session. Note it in the design as an exception to rule 5 |
| `ClaimOutcome` | **Accept.** `#[non_exhaustive]`, and only store authors need it, so no export from the root is fine. `Refused` becomes `ConcurrencyFailure`, and beginning again gives the exact reason |

## Public API against v0.1.0-rc.1

- The six store traits that I compared (security token, session, user account, two-factor, user login, user token) differ from the tag **only in comments**. The new methods are inherent and the new trait is separate, so I see nothing that stops old code from compiling.
- **The change of behaviour in `reset_password` is real.** A store of the host compiles and stays unsafe. CHANGELOG, `docs/upgrading.md` and the trait all say so clearly.
- `ExternalLogin` and `LinkOutcome` are exported from the root. Their names and documentation are good.
- Optional: add the new paths to `tests/public_paths.rs` at the release.

## Tests

- By reading, the sweeps would notice a missing session check, a missing stamp check, or a login that survives. The controls at the end show that the method finds a real gap.
- I could not show that a test fails with its protection removed. `testing.md` asks for that, and I saw no record of it in the commits.

## Not tested

- **No build, Clippy, test or doctest on any database:** not allowed in this task.
- PostgreSQL and MySQL behaviour, above all the unique-violation retry and deadlocks: from reading and general knowledge of the engines.
- The cause of the failure of `nobody_gets_around_the_removal_of_one_login`: NEW-1 is a possible explanation, not a proven one.
- Run time of the sweeps, and the cost of `data_locks`.
- Public API outside the six store traits, such as the managers and `src/lib.rs`, was not fully compared with the tag.

## Proposed lessons

- A test that pauses one side must put a timeout around **every** database call, and must ask for the lock again in its loop. Evidence: NEW-1, where the 20-second limit is checked only between calls and `locked` is read once. Belongs in: `.claude/rules/testing.md`
- Code that handles a unique violation after a lock needs a test on PostgreSQL and MySQL, because SQLite's single write lock hides that path. Evidence: NEW-4. Belongs in: `.claude/rules/database.md`
