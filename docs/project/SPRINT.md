# Sprint 1

**Status:** running, from 30 December 2026 to 13 January 2027. Approved by the Product Owner on 30 December 2026.

**Goal:** `0.1.0-rc.1` is on crates.io.

| ID | Task | Owner | Status | Acceptance criteria | Evidence |
| --- | --- | --- | --- | --- | --- |
| **T-01** | **RT-A10-2 (medium): interrupts the sprint** | Main session | done | Fixed with a test over HTTP that fails without the fix, attacked by a fresh agent | RUN: [fix and attack](../PRODUCTION_RELEASE_DECISION.md#the-fix-of-rt-a10-2). Reviewed by a fresh agent. Closed by the Product Owner on 31 December 2026. Not committed, not in CI |
| A-10 | Attack the fix of RT-A10-1 a second time | Agent, in a session of its own | done | The [brief](../security/red-team/A10_NEXT_BRIEF.md) is done, the report is saved, and its strongest attacks were repeated | [Report](../security/red-team/A10_SECOND_REPORT.md). RUN again by the main session: [log](../security/red-team/REMEDIATION_LOG.md) |
| T-02 | RT-A10-3 (low): fix or accept | Main session; Product Owner decides | review: documented, not accepted yet | Fixed with a test on MySQL, or accepted with a reason | [Checklist](../security-model.md#checklist-for-host-applications) |
| A-01 | Merge `develop` into `master` | Product Owner | review | [A-01](../RELEASE_PLAN.md#a-01-keep-the-documents-on-develop-and-master-without-broken-links-and-lost-files) | [Pull request 9](https://github.com/meccar/axum-identity/pull/9), [CI passed on `aa7b5eb`](https://github.com/meccar/axum-identity/actions/runs/52725662790). A new commit needs a new run |
| A-07 | Switch on private vulnerability reporting | Product Owner | review | [A-07](../RELEASE_PLAN.md#a-07-a-private-way-to-report-vulnerabilities) | RUN on 30 December 2026: GitHub's API answers `"enabled": true`. Missing: that its notifications reach the Product Owner |
| A-12 | Account and token for crates.io | Product Owner | todo | [A-12](../RELEASE_PLAN.md#a-12-account-and-token) | - |
| A-09 | Full CI run, started by hand | Product Owner starts it, main session checks it | todo | [A-09](../RELEASE_PLAN.md#a-09-close-the-gaps-in-ci) | - |
| A-11 | Freeze and verify | Main session | todo | [A-11](../RELEASE_PLAN.md#a-11-freeze-and-verify) | - |
| A-13 | Tag, then publish | Product Owner | todo | [A-13](../RELEASE_PLAN.md#a-13-publish-by-hand) | - |
| A-14 | Look at the result | Main session | todo | [A-14](../RELEASE_PLAN.md#a-14-look-at-the-result) | - |

**Order:** T-01 and T-02 come first, because they can change the code. A-11 needs everything above it, A-13 needs A-11. A-02 to A-06 and A-08 were done before the sprints began: see the [release plan](../RELEASE_PLAN.md#part-a-010-rc1).

## Needs the Product Owner

1. RT-A10-3, RT-A10-4 and RT-A10-5 (all low) are documented: accept them for rc.1? RT-A10-6 (low, new): accept it, or put it into the backlog?
2. A-07: do GitHub's notifications arrive?

The meetings of this sprint: [sprints/01.md](sprints/01.md).
