# Sprint 1

**Status:** running, from 30 December 2026 to 13 January 2027. Approved by the Product Owner on 30 December 2026.

**Goal:** `0.1.0-rc.1` is on crates.io.

| ID | Task | Owner | Status | Acceptance criteria | Evidence |
| --- | --- | --- | --- | --- | --- |
| **T-01** | **RT-A10-2 (medium): interrupts the sprint** | Main session | done | Fixed with a test over HTTP that fails without the fix, attacked by a fresh agent | RUN: [fix and attack](../PRODUCTION_RELEASE_DECISION.md#the-fix-of-rt-a10-2). Reviewed by a fresh agent. Closed by the Product Owner on 31 December 2026. Commit `86eee78`, [CI passed](https://github.com/meccar/axum-identity/actions/runs/52878575425) |
| A-10 | Attack the fix of RT-A10-1 a second time | Agent, in a session of its own | done | The [brief](../security/red-team/A10_NEXT_BRIEF.md) is done, the report is saved, and its strongest attacks were repeated | [Report](../security/red-team/A10_SECOND_REPORT.md). RUN again by the main session: [log](../security/red-team/REMEDIATION_LOG.md) |
| T-02 | RT-A10-3 (low): fix or accept | Main session; Product Owner decides | done | Fixed with a test on MySQL, or accepted with a reason | Accepted by the Product Owner on 31 December 2026, for rc.1: [reason](../PRODUCTION_RELEASE_DECISION.md#open-findings-and-accepted-risks). Documented in the [checklist](../security-model.md#checklist-for-host-applications) |
| A-01 | Merge `develop` into `master` | Product Owner | done | [A-01](../RELEASE_PLAN.md#a-01-keep-the-documents-on-develop-and-master-without-broken-links-and-lost-files) | [Pull request 10](https://github.com/meccar/axum-identity/pull/10), merged on 31 December 2026. RUN: `git diff` between `master` and `ed36f2f` is empty |
| A-07 | Switch on private vulnerability reporting | Product Owner | done | [A-07](../RELEASE_PLAN.md#a-07-a-private-way-to-report-vulnerabilities) | RUN on 30 December 2026: GitHub's API answers `"enabled": true`. The Product Owner confirmed on 31 December 2026 that its notifications arrive |
| A-12 | Account and token for crates.io | Product Owner | done | [A-12](../RELEASE_PLAN.md#a-12-account-and-token) | Said by the Product Owner on 31 December 2026. The token is stored by Cargo on their machine, and was not looked at |
| A-09 | Full CI run, started by hand | Product Owner starts it, main session checks it | done | [A-09](../RELEASE_PLAN.md#a-09-close-the-gaps-in-ci) | [All six jobs passed](https://github.com/meccar/axum-identity/actions/runs/52879927501) on `39b6ab9`, on 31 December 2026. Logs not read: a missing database fails the jobs |
| A-11 | Freeze and verify | Main session | done, one criterion waived | [A-11](../RELEASE_PLAN.md#a-11-freeze-and-verify) | RUN on `ed36f2f`: [results](../PRODUCTION_RELEASE_DECISION.md#what-was-verified). The Product Owner skipped the full CI run on this commit |
| A-13 | Tag, then publish | Product Owner | done | [A-13](../RELEASE_PLAN.md#a-13-publish-by-hand) | RUN on 31 December 2026: crates.io has the version with the checksum that was recorded, and the tag is on `ed36f2f` |
| A-14 | Look at the result | Main session | doing | [A-14](../RELEASE_PLAN.md#a-14-look-at-the-result) | RUN on 31 December 2026: all links of the README with the tag work. Its first example, in a new project with the crate from crates.io, registers, signs in, opens the protected route and signs out; a wrong password and the ended session get 401. docs.rs has built the documentation |
| T-05 | Sort `src/core/abstractions` into `public` and `internal`. Added by the Product Owner on 31 December 2026 | `software-engineer` | done | What developers use is in `public`, what only the crate needs in `internal`. Every path of `0.1.0-rc.1` still compiles. No behaviour changes. All tests pass on the three databases | RUN on 31 December 2026, uncommitted: 5,900 tests on SQLite, PostgreSQL and MySQL, none failed or skipped. The public API of five feature sets, compared with `0.1.0-rc.1`: nothing lost or changed. Rust 1.94.0 compiles it. A fresh `code-reviewer` approved it, after four small corrections. One MySQL test failed in an earlier run: T-06 |

**Order:** T-01 and T-02 come first, because they can change the code. A-11 needs everything above it, A-13 needs A-11. A-02 to A-06 and A-08 were done before the sprints began: see the [release plan](../RELEASE_PLAN.md#part-a-010-rc1).

## Needs the Product Owner

1. A-14: revoke the token for crates.io, and make a new one for the next release.
2. The goal is reached: hold the review of the sprint early?

The meetings of this sprint: [sprints/01.md](sprints/01.md).
