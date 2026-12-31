# Backlog

In order of priority, which only the Product Owner changes. What the present sprint takes from here moves to the [board](SPRINT.md). For A-* and B-*, the [release plan](../RELEASE_PLAN.md#part-b-010) has the details and the acceptance criteria.

## For 0.1.0

| ID | Task | Owner | Status | Acceptance criteria | Evidence |
| --- | --- | --- | --- | --- | --- |
| B-01 | Try authenticator apps | Product Owner | todo | [Checklist](../RELEASE_PLAN.md#authenticator-apps) complete for two apps | - |
| B-02 | Try the example in a real browser | Product Owner | todo | [Checklist](../RELEASE_PLAN.md#real-browser) complete | - |
| B-03 | Try it behind a real proxy | Product Owner | todo | [Checklist](../RELEASE_PLAN.md#real-proxy) complete | - |
| B-10 | Review by fresh agents | Agents, in new sessions | todo | Release plan | - |
| B-05 | Deal with the findings | Agents, Product Owner | todo | Release plan | - |
| T-03 | Decide again about the timing difference (SEC-3) | Product Owner | todo | The decision is in the release decision, with a reason | - |
| T-04 | Decide again about RT-A10-3 to RT-A10-6 (all low) | Product Owner | todo | Each is fixed, or accepted for 0.1.0 with a reason in the release decision | - |
| B-04 | Review by a person from outside | Product Owner | blocked: nobody in sight | Release plan | - |
| B-06 | Trusted publishing | Main session, Product Owner | todo | Release plan | - |
| B-07 | Protect `master` and release tags | Product Owner | todo | Release plan | - |
| B-08 | Freeze and verify again | Main session | todo | Release plan | - |
| B-09 | Release 0.1.0 | Product Owner | todo | Release plan | - |

## After 0.1.0

Not in order yet. All are `todo` without an owner. Acceptance criteria are written when one is planned.

| ID | Idea | More |
| --- | --- | --- |
| I-01 | Sign-in with OpenID Connect. Goal of [milestone 2](ROADMAP.md#milestone-2-external-sign-in) | [Design](../oauth-oidc-design.md) |
| I-02 | Passkeys | [Feature matrix](../feature-matrix.md) |
| I-03 | Rate limits shared by several instances | [Design](../rate-limiting-design.md) |
| I-04 | Support for several instances | [Release decision](../PRODUCTION_RELEASE_DECISION.md#deployment-profiles) |
| I-05 | Short codes for phone numbers | [Feature matrix](../feature-matrix.md) |
| I-06 | Role membership by role name | [R-21](../implementation-roadmap.md#r-21-roles-by-name) |
| I-07 | Claims in batches | [R-22](../implementation-roadmap.md#r-22-complete-claim-operations) |
| I-08 | Role claims | [Feature matrix](../feature-matrix.md) |
| I-09 | A builder for the managers | [R-17](../implementation-roadmap.md#r-17-a-builder-that-builds) |
| I-10 | Tests with MariaDB and Windows | [Not tested](../PRODUCTION_RELEASE_DECISION.md#not-tested) |
| I-11 | Long load tests | [Not tested](../PRODUCTION_RELEASE_DECISION.md#not-tested) |
