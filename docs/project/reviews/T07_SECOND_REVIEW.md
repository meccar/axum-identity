# T-07, second look: review

- **Date:** 2027-01-02
- **Commit:** 5750671d9195637a2b67f697614e59d29cf85de9 plus the uncommitted working tree, plus `t07-2.diff`. RUN `git apply --check`: it applies. RUN `diff`: the author's tree `s2/t07` equals the repository plus this diff, in `src` and `tests`.
- **Scope:** only the change since the first look, and `t07-logs/round2`. I built nothing and ran no tests. "LOG" means that I read the author's log.
- **Verdict:** **Ready.** NEW-1 and NEW-2 are settled, and NEW-3 is settled apart from one sentence for the task record.

## Findings

No new ones. State of the earlier ones (closing them is not mine to do):

- **NEW-1 (low): fixed.** READ: `assert_all_returned` (`tests/common/mod.rs:293`) starts its clock right after the request is given up, and has separate messages for "lost" and "closing hung". LOG: with a 20 s sleep put into SQLx's `close`, 13 of 13 MySQL tests fail with "closing hung", in both runs.
- **NEW-2 (informational): fixed.** READ: the gate test uses the helper and keeps both checks, its comment and its context.
- **NEW-3 (informational): the evidence now includes the `src` mutation.**
  - `mutant-workaround-src.diff` turns off the `close_on_drop` branch in `transaction.rs`, and `mutant-workaround-tests.diff` removes the hook's 1 s limit.
  - LOG: 11 of 13 fail, in both runs: 9 with "a revoked session is accepted", and the gate and hook tests with "the pool lost its connection".
  - **Still to write in the task:** `a_cancelled_sign_in…` and `a_cancelled_change_of_roles_or_claims…` pass without the workaround. They did before this diff too, so it is no regression, but "they fail when the protection is removed" does not hold for these two. They do fail when closing hangs.

## Can "closing hung" fail falsely during a 5 s pause?

**Not in any of the three places, as far as I can trace it.** READ: it needs size 0 and at least 5 s elapsed.

| Place | What happens while the server is paused |
| --- | --- |
| `cancellation.rs`, MySQL | The guard closes: `Quit` and a socket shutdown, with no wait for an answer. A released connection waits for its ping and comes back with size 1, so the check does not apply. |
| `cancellation.rs`, PostgreSQL and SQLite | The connection goes back to the pool, on PostgreSQL after a ping that waits out the pause: size 1. |
| Documented hook | `ROLLBACK` is cut off after 1 s, then the same quick close: about 1 s. If the pause starts after the `ROLLBACK`, the ping waits and size is 1. |
| Gate test | As the first row. The close only has to reach the proxy inside the test process. |

LOG: all paused runs pass: MySQL 2 of 2 (13 tests), PostgreSQL 2 of 2 (11), and each of the two `mysql.rs` tests alone 2 of 2 with only 0.3 s between pauses.

What remains is a stall of the **test process itself** for 5 s or more just after a request is given up, for example from heavy swapping. The gate test already had that risk, and the old 5 s limits had it too. I would accept it.

## Not tested

- Anything by running it myself, as instructed.
- The checksums: the binaries are no longer there, so I could not compare them. The listed ones all differ, and the mutants fail in the expected ways.
- The full PostgreSQL and MySQL suites with this diff. LOG: `make verify` ends with EXIT 0, but PostgreSQL and MySQL are NOT TESTED there. `make verify-databases` is still open.

## Proposed lessons

- None new. The two from the first report stand. This round supports both: the mutant that hangs on close proved the separate check, and the saved `src` diff made the evidence checkable.
