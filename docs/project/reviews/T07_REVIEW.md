# T-07, cancellation tests that survive a standstill: review

- **Date:** 2027-01-02
- **Commit:** 5750671d9195637a2b67f697614e59d29cf85de9 plus the uncommitted working tree, plus `t07.diff`. RUN `git apply --check`: it applies. RUN `diff -rq`: `src` of the author's tree `s2/t07` equals the repository.
- **Scope:** `t07.diff`, `src/infra/stores/transaction.rs`, the pool source of `sqlx-core` 0.9.1, part of `sqlx-mysql` 0.9.1, and the logs in `t07-logs`. I built nothing and ran no tests. "LOG" below means that I read the author's log of a run.
- **Verdict:** **Changes needed**, one small one (NEW-1). The approach is right and the logs support the main numbers, but one kind of failure that the old tests noticed now passes.

Line numbers are those after the diff is applied.

## Findings

### NEW-1: a close that hangs for 5 s is no longer noticed

- **Severity:** low (test only; no present defect found)
- **Where:** `/Users/meccar/Projects/axum-identity/tests/common/mod.rs:292`, used at `tests/contract/cancellation.rs:62` and `tests/mysql.rs:202`
- **Preconditions:** a later change to SQLx or to the guard makes closing an abandoned MySQL connection hang. Each abandoned request then blocks a place in the pool for 5 s.
- **Evidence:** READ.
  - `take_and_close` in SQLx gives up after `CLOSE_ON_DROP_TIMEOUT` = 5 s. The size then drops to 0, so `all_returned` sees 0 == 0 and returns true.
  - Before, the next request had an acquire timeout of 5 s that started just after the close. It would almost certainly have ended in `PoolTimedOut`, because it still had to log in.
  - The gate test still checks this (`closed_in_time`, `tests/mysql.rs:359`), but only for `authenticate_session` and the sign-in of an unknown user. It does not cover the transactions in `cancellation.rs`.
  - More generally, any return that takes between 5 and 30 s now passes. For a ping that has to be so, because a paused server looks the same. For a close it does not: MySQL's `close` sends `Quit` and shuts down without waiting for an answer.
- **Fix:** move the `closed_in_time` check into the helper, with its clock started there: after the wait, `pool.size() > 0 || elapsed < 5 s`. Keep the two failure messages apart ("lost" and "closing hung"). By reading, this survives a pause in both new places: the guard's close needs no answer, and the documented hook closes after its own limit of 1 s.

### NEW-2: the gate test repeats the helper

- **Severity:** informational
- **Where:** `tests/mysql.rs:348-353`
- **Preconditions:** none
- **Evidence:** READ: the same loop and the same limit of 30 s.
- **Fix:** yes, it should use the helper. With NEW-1 fixed, both of its assertions come from there. Keep its comment about close and ping, and the `{call}, after {bytes} bytes` context.

### NEW-3: the logs prove a little less than they seem to

- **Severity:** informational
- **Where:** `t07-logs/prove2.out`, `log-mut-mysql.txt`, `mutant-variants.diff`
- **Preconditions:** none
- **Evidence:** LOG and READ.
  - **Workaround removed:** 9 tests in `cancellation.rs` fail with "a revoked session is accepted", none with "lost its connection". The new assertion fires there only in the `lost` variant, which also adds a `ROLLBACK` hook without a time limit. That shows that the helper detects a hung connection, not that removing the workaround alone triggers it in these tests. The gate test does show that ("not back after 30 s").
  - **Two tests pass without the workaround:** `a_cancelled_sign_in…` and `a_cancelled_change_of_roles_or_claims…`. They also pass in `mutbase`, so this is not new, but they do not prove the protection on MySQL. The T-07 criterion "fail when the protection is removed" is not met for them.
  - **The lock variant** uses a lock that the test takes itself. It proves that the 10 s limit fires, not that an abandoned call would hold a lock.
  - **The mutation of `transaction.rs` is not recorded.** `mutant-variants.diff` contains only test files, and the `mut` tree is gone. The failures fit the claimed change, but I could not confirm it.
  - **The documented-setting test never failed on the base with pauses.** Its old 5 s limit is the same hazard by reading, but these runs do not show it.
- **Fix:** add the `src` part of the mutation to the evidence, and name the two tests in the task. No code change.

## Checked and found right

- **`size() == num_idle()` at this point:** READ.
  - The abandoned future is dropped before `give_ups.run` returns, and nobody else uses the pool.
  - A connection in use, pinging, in `after_release` or still closing counts in `size` but not in `num_idle`, so the helper waits.
  - Size 0 means closed and the place is free, so it is not a loss.
  - A hung ping or hook keeps size 1 and idle 0 for good, so a permanent loss is still noticed, after 30 s instead of 5 s.
  - `release` raises `num_idle` just before the permit is free. That is harmless, because the next acquire waits for the permit.
- **Lock check:** the 10 s limit is unchanged. It now starts after the connection is back, still covers a login during one 5 s pause, and is far below 50 s.
- **Documented setting:** LOG: the test fails in both mutant runs. In the first a row is missing (left 0, right 1). In the second, with only the time limit removed, the connection is lost.
- **Numbers:** LOG.

| Runs | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| New, no pauses | 5 of 5 pass (11 tests) | 5 of 5 pass (11) | 5 of 5 pass (13) |
| New, 5 s pauses | not done | 3 of 3 pass | 3 of 3 pass |
| Base, 5 s pauses | not done | 3 and 4 tests fail | 2 and 3 tests fail |

  All 12 base failures are `PoolTimedOut`. Most are in the setup or in the call itself, and only one is at the old "the pool has its connection" check. Removing `acquire_timeout(5 s)` is therefore the main cure. The longer run times fit real pauses.
- **`make verify`:** LOG: EXIT 0, with PostgreSQL and MySQL NOT TESTED.

## Not tested

- Anything by running it myself: no build and no databases, as instructed.
- The full PostgreSQL and MySQL suites with this diff. The logs cover only the filtered 11 and 13 tests, so `make verify-databases` is still open.
- Standstills much longer than 5 s, and a standstill of the whole machine instead of the database container.
- A close that really hangs (NEW-1 is by reading).

## Proposed lessons

- When a test's time limit is raised or replaced, list which failures the old limit caught, and keep a separate check for each one that a slow server cannot cause. Evidence: NEW-1. Belongs in: `.claude/rules/testing.md`
- Save the diff of the removed protection itself with the logs, not only the changed tests. Evidence: NEW-3, the mutation of `transaction.rs` can no longer be checked. Belongs in: `.claude/rules/testing.md`, merged into the existing line about removed protections.
