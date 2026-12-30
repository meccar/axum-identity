# Sprint 1

**Status:** running, from 30 December 2026 to 13 January 2027. Approved by the Product Owner on 30 December 2026.

**Goal:** `0.1.0-rc.1` is on crates.io.

| ID | Task | Owner | Status | Acceptance criteria | Evidence |
| --- | --- | --- | --- | --- | --- |
| A-10 | Attack the fix of RT-A10-1 a second time | Agent, in a session of its own | doing | The [brief](../security/red-team/A10_NEXT_BRIEF.md) is done, the report is saved, and its strongest attacks were repeated | [First attack](../security/red-team/A10_FIX_REPORT.md) |
| T-01 | RT-A10-2 (low to medium): fix or accept | Main session; Product Owner decides | todo | Its final severity is set. Fixed with a test, or accepted with a reason | - |
| T-02 | RT-A10-3 (low): fix or accept | Main session; Product Owner decides | todo | Fixed with a test on MySQL, or accepted with a reason | - |
| A-01 | Merge `develop` into `master` | Product Owner | review | [A-01](../RELEASE_PLAN.md#a-01-keep-the-documents-on-develop-and-master-without-broken-links-and-lost-files) | [Pull request 9](https://github.com/meccar/axum-identity/pull/9), [CI passed on `177abd4`](https://github.com/meccar/axum-identity/actions/runs/52715213621). A new commit needs a new run |
| A-07 | Switch on private vulnerability reporting | Product Owner | review | [A-07](../RELEASE_PLAN.md#a-07-a-private-way-to-report-vulnerabilities) | RUN on 30 December 2026: GitHub's API answers `"enabled": true`. Missing: that its notifications reach the Product Owner |
| A-12 | Account and token for crates.io | Product Owner | todo | [A-12](../RELEASE_PLAN.md#a-12-account-and-token) | - |
| A-09 | Full CI run, started by hand | Product Owner starts it, main session checks it | todo | [A-09](../RELEASE_PLAN.md#a-09-close-the-gaps-in-ci) | - |
| A-11 | Freeze and verify | Main session | todo | [A-11](../RELEASE_PLAN.md#a-11-freeze-and-verify) | - |
| A-13 | Tag, then publish | Product Owner | todo | [A-13](../RELEASE_PLAN.md#a-13-publish-by-hand) | - |
| A-14 | Look at the result | Main session | todo | [A-14](../RELEASE_PLAN.md#a-14-look-at-the-result) | - |

**Order:** A-10, T-01 and T-02 come first, because they can change the code. A-11 needs everything above it, A-13 needs A-11. A-02 to A-06 and A-08 were done before the sprints began: see the [release plan](../RELEASE_PLAN.md#part-a-010-rc1).

## Needs the Product Owner

1. RT-A10-2 is rated "low to medium". Above low it blocks the release and interrupts the sprint: which is it?
2. RT-A10-1 can be closed only by you, after the second attack.

The meetings of this sprint: [sprints/01.md](sprints/01.md).
