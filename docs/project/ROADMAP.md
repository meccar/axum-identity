# Roadmap

A milestone is 4 sprints of 2 weeks. The Product Owner sets the goals. Tasks are in the [backlog](BACKLOG.md), the present sprint is on the [board](SPRINT.md).

## Milestone 1: rc.1, then 0.1.0

**Status:** approved by the Product Owner on 30 December 2026.

**Goal:** publish `0.1.0-rc.1`, then meet the [gates for 0.1.0](../PRODUCTION_RELEASE_DECISION.md#open-gates).

| Sprint | Goal | Tasks |
| --- | --- | --- |
| [1](sprints/01.md) | `0.1.0-rc.1` is on crates.io | A-01, A-07, A-09 to A-14, T-01, T-02 |
| 2 | Tried with real authenticator apps, a real browser and a real proxy | B-01, B-02, B-03 |
| 3 | Reviewed again, and nothing above low is open | B-10, B-05, T-03, T-04, and B-04 if a reviewer is found |
| 4 | `0.1.0` is verified, and the Product Owner has decided about its release | B-06 to B-09 |

Sprints 2 to 4 are an outline. Each gets its plan when it begins.

**Biggest risk:** no reviewer from outside is in sight (B-04). Then 0.1.0 can still be released, but [not as "ready for controlled production"](../RELEASE_PLAN.md#what-010-may-be-called).

**Not in this milestone:** new features. They wait in the [backlog](BACKLOG.md#after-010).

## Milestone 2: external sign-in

**Status:** goal and outline approved by the Product Owner on 31 December 2026. It begins when milestone 1 is finished, on 24 February 2027 at the earliest.

**Goal:** users can sign in with an account at another provider, by OpenID Connect ([design](../oauth-oidc-design.md)). Released as `0.2.0`, if the Product Owner decides so.

| Sprint | Goal |
| --- | --- |
| 5 | The design is checked again, a library is chosen, and users without a password are supported |
| 6 | Sign-in with one provider works on SQLite, PostgreSQL and MySQL |
| 7 | Linking and unlinking are safe, and an example shows them |
| 8 | Attacked by fresh agents, findings dealt with, and `0.2.0` is ready for a decision |

**Before sprint 5:** results of `identity-feature-auditor` and `business-analyst`, and what users of `0.1.0` reported. They can change this outline, which then needs a new approval. Each sprint gets its plan when it begins. A new dependency needs the approval of the Product Owner.

**To decide in sprint 5:** the recommended library, `openidconnect`, needs a version of `rsa` with a known advisory, so `make audit` would fail without a written exception ([PD-1](../authentication-architecture.md#decisions-needed)).

**Biggest risk:** a mistake in linking accounts lets someone take one over.

**Not in this milestone:** passkeys, and support for several instances with shared rate limits. The Product Owner chose this goal over them.
