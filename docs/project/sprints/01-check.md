# Independent check of sprint 1, 1 January 2027

I changed nothing. Git state was `develop` at `5750671` plus 5 uncommitted files.

## Verdict: goal reached, yes

RUN (curl on the crates.io API): `0.1.0-rc.1` was published on 2026-12-31 at 03:10:12 UTC and is not yanked. Its checksum `64936294…403a` is the one in the release decision.

The goal is met, but **not every `done` meets workflow.md**:
- No review is recorded for A-01, A-09, A-11, A-12 and A-13.
- A-09 and A-11 each have a criterion that was not met to the letter.

## By task

"Review" means a review on record by someone who did not do the task.

| Task | Criteria met | Evidence checked | Review |
| --- | --- | --- | --- |
| T-01 | Yes | READ: third report, addendum, log. RUN (API): run 52878575425 passed on **`39b6ab9`**. The run on `86eee78` itself was cancelled. RUN (`git diff`): outside `docs/`, only README and CHANGELOG differ | Yes, fresh agent |
| A-10 | Yes | READ: report, and the repetition in the log | Yes, repeated by the main session |
| T-02 | Yes, accepted with a reason | READ: release decision, log | Product Owner's decision |
| A-01 | Yes | RUN (API, `git diff ed36f2f 6b27f50`): PR 10 merged, diff empty | **None recorded**, 0 reviews on the PR. My check agrees |
| A-07 | Yes | RUN (API): `"enabled":true`. Notifications: Product Owner's word | API check recorded |
| A-12 | By the Product Owner's word only | Not checkable | **None** |
| A-09 | **Not literally:** the plan wants the package job's log read for `NOT RUN`, and the board says it was not | RUN (API): all 6 jobs passed on `39b6ab9` | Main session checked a run it did not start, but also prepared the task |
| A-11 | **In part.** Full CI on this commit was waived. The plan also asks to look up SQLx #4428 and #4468 again: the latest record is 29 December | RUN: code checksum recomputed from `ed36f2f`, matches. Both local `.crate` files match. `db.log`: 3,973 passed, 0 failed. SQLx looked up today: both still open and unmerged | **None recorded** |
| A-13 | Yes, apart from A-11's waiver | RUN: tag points to `ed36f2f`, made at 03:07:55 UTC, before publishing. Whether it was pushed first: not checkable | **None recorded**. My check agrees |
| A-14 | Yes, if the main session's trial is accepted | See below | This check, in part |
| T-05 | Yes | READ: layout, `mod.rs`, re-exports of old paths. RUN (log): `public_paths` passes in all 15 sets | Claimed. I found API comparison files in the scratchpad, but **no saved verdict** |
| T-06 | Yes. Cause stated as likely, not proven, which is honest | See below | Claimed, **no saved verdict** |

**A-14**
- RUN: docs.rs answers `doc_status: true`, the documentation page opens (200), and its build page lists one build.
- RUN: all 18 external links in the README at the tag return 200. I matched their heading anchors, and those within the page, against the headings by eye.
- **Trial project: not confirmed.** I found no log or folder of it in the scratchpad. It rests on the main session's word.
- Token revoked: Product Owner's word.

**T-06 and the test numbers** (RUN: grep and awk on the logs)
- `final-databases.log`: 120 results, **5,900 passed, 0 failed, 0 ignored. The board is right.** That is the release's 5,885 plus 15 for `public_paths`. With all features, MySQL took 168 s and PostgreSQL 52 s, so they really ran.
- `final-verify.log`: 1,588 passed, 0 failed. **But it had no database URLs.** Its 337 MySQL and 330 PostgreSQL tests "passed" in 0.01 and 0.03 s without running, and it ends with `NOT TESTED` for both. It proves SQLite only. The board should say so.
- No file in `src`, `tests`, `examples` or `migrations` is newer than `final-verify.log`.
- Five loaded runs passed, slowest request 79 ms. With the protection removed, the connection was still gone after 60 s, and the applied test fails. The "closing hangs" variant fails too; its test file differs from the applied one only in formatting.
- **No CI run exists for `5750671`** (RUN, API), and the applied test is not committed.

## Discrepancies

1. **Release plan is stale:** it still says "Nothing is published". Blockers 2, 7 and 9 read as open. A-11, A-13 and A-14 have unticked boxes or no result.
2. **Gate 8 is narrower than the backlog:** the release decision names only the timing difference. T-04 also demands a decision on RT-A10-3 to RT-A10-6.
3. **Other low findings:** B-05 wants all lows accepted in writing. I found only recommendations, no acceptance, for RT-601, RT-202, the rest of RT-721, the other part of SEC-3, and the finding without an ID. No task names them.
4. **Roadmap:** the row for sprint 1 lacks T-05 and T-06.
5. **Board:** "done, one criterion waived" is not a status in workflow.md.
6. **Test numbers:** the 5,900 is only on the board, while reporting.md makes the release decision their owner.
7. **Finding statuses agree** between release decision, security model and log: RT-A10-1 and -2 closed, -3 to -6 accepted for rc.1 only. No open finding above Low is recorded.

**Carries over:** no unfinished work once A-14 is accepted. Still to do: commit the open changes, run CI on the result, and correct the points above.

## For the Product Owner

1. Accept A-14? **Recommended: yes**, noting that the trial was not independently repeated.
2. Accept this check as the missing review for A-01 and A-13? **Recommended: yes.** For A-09 and A-11, also record the unread log and the late SQLx lookup as exceptions. A-12 can rest only on your word.
3. Start a full CI run by hand once the open changes are committed? **Recommended: yes.**
4. Should T-04 cover every low finding that is not yet accepted? **Recommended: yes.**

## Not checked

- Trial project, token, notifications, and the crates.io page as rendered (I checked its README at the tag).
- CI logs.
- The log of the 1,912 SQLite tests in A-11: I did not find it. Also not confirmed: `cargo audit`, Clippy and the dry run on `ed36f2f`.
- T-05: I did not repeat the API comparison or the Rust 1.94 build. I saw no record that `performance` was built after it, which CLAUDE.md asks for after an API change.
- I reran no tests and no attacks.

## Proposed lessons

1. **`testing.md`:** a log without `NOT RUN` does not prove that the databases ran, because Cargo hides the output of passing tests. Cite `REQUIRE_DB_TESTS=1` or the duration. Evidence: `final-verify.log` has 0 matches for `NOT RUN`, yet 337 MySQL tests took 0.01 s.
2. **`workflow.md`:** the evidence of a `done` task names its reviewer and where the verdict is saved. Evidence: five tasks without a recorded review, and two (T-05, T-06) whose verdict I could not find.
