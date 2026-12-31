# Reporting: findings, evidence and who owns a fact

## One owner for each fact

| Fact | Owner |
| --- | --- |
| Status of a finding | [Release decision](../../docs/PRODUCTION_RELEASE_DECISION.md), until `docs/security/FINDINGS.md` exists |
| Commit, checksum, test numbers, CI | [Release decision](../../docs/PRODUCTION_RELEASE_DECISION.md) |
| Status, owner and priority of a task | [Board](../../docs/project/SPRINT.md) and [backlog](../../docs/project/BACKLOG.md). For A-* and B-*, the [release plan](../../docs/RELEASE_PLAN.md) says what they involve and when they are done |
| Behaviour that users see | `README.md` and the guides, such as [upgrading](../../docs/upgrading.md) |

Everywhere else, link to the owner. Do not copy.

## Evidence

- Mark every claim **RUN**, with the command, or **READ**.
- "NOT RUN" is not a pass, and neither is a test that returned early or a check that you could not do. List them.
- Name the commit, and for tests the databases and feature sets.

## Severity

| | |
| --- | --- |
| Critical | Takes over accounts or gets in without credentials, in a normal host |
| High | The same with a realistic precondition, or skips a factor or revocation |
| Medium | A protection fails in part, a lasting outage by a stranger, or an API that most hosts would use unsafely |
| Low | Little effect, or unlikely preconditions |
| Informational | Hygiene, hardening, documentation |

Neither inflate nor play down.

## From finding to closed

- **Whoever fixed a finding cannot close it.** Only the owner of the project closes it, after an independent check. Until then it is "fixed".
- An agent that only reports returns its report. The main session saves it unchanged.
- **A saved report is never edited.** Later results and corrections go into `docs/security/red-team/REMEDIATION_LOG.md`, which only grows.
- Never use an ID twice. The main session gives new findings their final ID.

## Lessons

- **Every agent ends its report with "Proposed lessons"**, or "none". Each names the mistake or the useful technique, the evidence, and the file it belongs in.
- **Agents only propose.** They never edit agents, rules, skills or settings, and no agent has a `memory:` field.
- The owner of the project approves each lesson. Only then does the main session write it down.
- Keep a lesson only if it is likely to recur and can be checked. Replace or merge old text rather than only adding.
