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
| T-04 | Decide about every low finding that is not accepted for 0.1.0: RT-A10-3 to RT-A10-6 again, RT-601, RT-202, the remainder of RT-721, the other part of SEC-3, and the one without an ID. The timing is T-03 | Product Owner | todo | Each is fixed, or accepted for 0.1.0 with a reason in the release decision | - |
| T-08 | Correct the release plan and the release decision, which are out of date in parts: [discrepancies 1, 2 and 6](sprints/01-check.md#discrepancies) | Main session | todo | The release plan says what is published and which blockers are open. Gate 8 names every finding of T-04. The release decision has the test numbers of `develop` | - |
| B-04 | Review by a person from outside | Product Owner | blocked: nobody in sight | Release plan | - |
| B-06 | Trusted publishing | Main session, Product Owner | todo | Release plan | - |
| B-07 | Protect `master` and release tags | Product Owner | todo | Release plan | - |
| B-08 | Freeze and verify again | Main session | todo | Release plan | - |
| B-09 | Release 0.1.0 | Product Owner | todo | Release plan | - |

## For developers who use the crate

Approved by the Product Owner on 31 December 2026, for after 0.1.0. All are `todo` without an owner. The [roadmap](ROADMAP.md) says when each comes. The criteria are a first version: the plan of the sprint makes them final.

**For all of them:** they have to work for B2B2B2C applications. It is not enough to let administrators in. Customers create their own roles, and a user may read, create, update or delete a resource if a role or group gives them that permission in the present organization. Everything holds on SQLite, PostgreSQL and MySQL.

| ID | Feature | Milestone | Effort | Acceptance criteria |
| --- | --- | --- | --- | --- |
| I-12 | Organizations with members, groups, roles and permissions, and a check on the handler | 3 | L | A role in organization A gives no access in B. Two organizations can use the same role name. A removed permission is refused on the next request. Nobody can create or assign a role with a right that they do not have. The last owner cannot be removed |
| I-13 | Guide: check any type of token, such as JWT or PASETO. The developer chooses | 3 | S to M | Tested examples for JWT, PASETO and one other. A valid token does not let a member of A only into B. The limits, such as no revocation at once, are named |
| I-14 | Error codes that an application can translate. The first part is on the [board](SPRINT.md#after-the-review). This is the rest | 3 | S to M | Each password rule has a code, in 0.2.0 or later. An unknown and a foreign organization give the same answer |
| I-16 | Helper to test protected routes | 3 | S | Ready users in two organizations. It is not in a default build |
| I-15 | Personal access tokens for scripts | 4 | L | A token for A is refused in B. It never has more rights than its user has now. Leaving the organization stops it at once. It cannot change the account |
| I-09 | A builder for the managers ([R-17](../implementation-roadmap.md#r-17-a-builder-that-builds)) | 4 | M | One expression from the pool to the managers. A wrong or repeated permission is an error at the start |
| I-17 | Ready-made routes, each chosen separately | 4, the first ones | L | An administrator of A cannot list, invite or change anyone in B. An invitation works once, for one address |
| I-18 | Tokens of a few minutes for other services, in a crate of its own | Later | L | Refused for another service or organization, and by our own session middleware |
| I-19 | See the application as a role | Later | M | It never adds a right, is refused for a role of another organization, and cannot change the account |

**Decided by the Product Owner on 31 December 2026:**

- A parent organization sees the data of its children only when someone grants it.
- One account can belong to several organizations.
- The final consumer is not a member, only a user who sees their own records.
- A code for each password rule breaks `PasswordValidator`. It comes in 0.2.0 or a later version, not in 0.1.0.

**Proposed for the design of I-12, not built or tried:** permissions are resource and action, such as `invoice:approve`, and are defined in code. Organizations, members, groups and roles are data, in new tables: the names in the present `roles` are unique in the whole application. Rights are read from the database on each request. The host checks that a record belongs to the organization. A trait lets a host use another engine, such as Casbin, Cedar or OpenFGA.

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
| I-10 | Tests with MariaDB and Windows | [Not tested](../PRODUCTION_RELEASE_DECISION.md#not-tested) |
| I-11 | Long load tests | [Not tested](../PRODUCTION_RELEASE_DECISION.md#not-tested) |
| I-20 | A normalizer of your own for user names, emails and role names. Low priority: a mistake can lead to duplicate accounts or refused sign-ins | [Feature matrix](../feature-matrix.md) |
| I-21 | Question: does anyone need the "claims identity and store options" in the roadmap of the README? If so, say which ones. If not, take the line out of the README, together with the release of 0.1.0 | [README](../../README.md#roadmap) |
