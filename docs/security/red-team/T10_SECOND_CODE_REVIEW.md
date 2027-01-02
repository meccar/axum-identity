# External logins, changes since 218bd20: code review

- **Date:** 2027-01-03
- **Commit:** `744e5821a82bf4e74eeb48a99e63be883be4e078` in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/merge2`. The tree was clean before and after.
- **Scope:** `git diff 218bd20..HEAD`. I read the changed store and manager methods, `in_transaction!`, the changed race tests, the three backend probes, the SQLx 0.9.1 pool hooks and error kinds, and the changed documentation. SQLite, PostgreSQL and MySQL by reading only.
- **Verdict:** **Ready**, provided the test run now in progress passes on all three databases. There are three informational findings, and none has to be fixed before merging.

Paths below are relative to merge2. **Code claims are READ.** I RAN only `git`, `grep` and file reads.

## Findings

### NEW-1: No test reaches the end of the retries

- **Severity:** Informational
- **Where:** `src/infra/stores/external_account_store.rs:317`, `:451`, `:502`; `tests/contract/external_races.rs`, `a_refused_address_is_looked_up_again` and `a_refused_login_is_looked_up_again`
- **Preconditions:** three collisions in a row, with the address or login free again after each one
- **Evidence:** READ. The forced tests cause exactly one refusal each. RUN `git grep "too_many_collisions\|MAX_COLLISIONS\|kept taking"`: no match under `tests`.
  - **Failure scenario:** somebody changes the last line to return the database error again. Its text can contain the address on MySQL. Every test still passes, because none gets that far. The present code is right.
- **Fix:** one more case with the gate: Bob takes the address back before each new try and gives it up before each lookup. Expect `Store`, with a text that does not contain the address.

### NEW-2: The time limit does not cover the setup of a round

- **Severity:** Informational (tests only)
- **Where:** `tests/contract/external_races.rs`: `prepare_several`, the closures given to `at_every_wait`, and the setup and final checks of the two forced tests
- **Preconditions:** the server stops answering on a connection that is already open, as when Docker hangs
- **Evidence:** READ. `interleave` and `held_back` have a limit of 60 seconds. `register`, `member`, `stored` and the lookups after a round run outside it. The pool's limit covers only getting a connection, not a statement. So such a stall still hangs the test without a message.
- **Fix:** put one generous `tokio::time::timeout` around each whole round, setup included. This is optional.

### NEW-3: Two documents describe the retry for a login, but not for an address

- **Severity:** Informational
- **Where:** `docs/architecture.md:139`; `docs/external-logins-design.md`, rule 6 of the transactions
- **Preconditions:** none
- **Evidence:** READ. Both speak only of a login that another request has added. `recover_account` now does the same for an address. A maintainer who relies on them could take its loop for unnecessary.
- **Fix:** architecture: "a login or address that another request has just taken". Rule 6: "read whose login or address it is".

## 1. The earlier points

| Earlier | In HEAD |
| --- | --- |
| NEW-1, probe can hang | **Settled** for the rounds. The lock is asked for again after 1 second, a round has a limit, and each probe accepts only its own lock error. For the rest, see NEW-2 above |
| NEW-2, README `register` | **Settled.** The user name is the generated ID, and the password is explained. The test uses `o'brien@example.com` and a user name that a stranger has taken |
| NEW-3, raw error from a recovery | **Settled.** It compares the holder's ID, makes 3 rounds, and then returns a neutral error |
| NEW-4, collisions untested | **Settled** for one collision. See NEW-1 above for three |
| NEW-5, answers missing in the README | **Settled** |
| NEW-6, documents | **Settled.** The ✅ for PostgreSQL and MySQL came with `eef5390`. The remediation log records passing runs there. After that commit, only comments and documentation changed (RUN `git diff eef5390..HEAD`) |
| NEW-7, luck in the sweeps | **Settled.** Restarts are counted and printed |

## 2. The code on the three databases

- **After a failed statement, nothing more runs in that transaction.** The error leaves the block and drops the transaction. The lookup and the next round each get a connection from the pool.
  - PostgreSQL and SQLite: the connection is rolled back before it is used again.
  - MySQL: the connection is closed. The next round may wait briefly for the old lock.
- **No connection is held during the lookup**, so a pool of one connection does not block itself.
- **All three drivers report the collision as a unique violation.** In `recover_account`, only the address can cause one.
- **The retry ends.** Another holder gives `AddressTaken`, and so `DuplicateEmail`. Nobody, or the user herself, starts a new round, 3 at most. Repeating is safe, because the stamps are fixed and nothing was kept.
- Deadlocks are counted separately, up to 10 attempts in each round.

## 3. The tests

- **Included correctly:** `tests/contract/mod.rs` has `external_races`, and all three backend files include `contract` and supply `Db`, `is_locked` and `is_waiting`.
- **The forced tests fail for the right reason:**
  - Without the retry, the call ends before the gate, or the result is a store error.
  - With the old check (`is_some()`), the case "given to her" gets `DuplicateEmail` and fails.
  - Without the lookup, "kept" passes the gate more than twice and fails.
  - The number of passes also shows that there was exactly one new try.
- **What can pass without testing the collision:**
  - The two tests with `at_every_wait` need only two pauses anywhere, not an overlap. Their comments say so, and the forced tests cover the collision.
  - On SQLite, `a_refused_login_is_looked_up_again` never gets a refused insert. Its comment says so. The address test does force a refusal there.
  - Without the database URLs, the PostgreSQL and MySQL tests print `NOT RUN` and pass, as in the whole project.

## 4. The documentation

README, doc comments and `docs/security-model.md` match the code in what this diff changed. I found no wrong statement, only the omission in NEW-3.

## Not tested

- **No build, Clippy, test or doctest:** not allowed in this task. I did not see the result of the run in progress.
- Whether the new tests fail with a protection removed: judged by reading. The remediation log says that the author removed seven protections on PostgreSQL and nine on MySQL, and that a test noticed each. I did not check that.
- Whether preparing four accounts at once can deadlock on MySQL and make a sweep fail now and then.
- Run time of the sweeps, and the cost of reading `data_locks`.
- Code that did not change since `218bd20`, except where the changed code calls it.

## Proposed lessons

- A retry with a limit needs a test that uses the limit up, not only one that retries once. Evidence: NEW-1. Belongs in: `.claude/rules/testing.md`
