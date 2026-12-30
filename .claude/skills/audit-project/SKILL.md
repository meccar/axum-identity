---
name: audit-project
description: Audits the whole axum-identity repository and refreshes its documentation (architecture, feature matrix, database compatibility, security model). Use when asked for a project audit or status, or when the docs may be out of date.
argument-hint: "[architecture|features|database|security]"
---

# Audit project

Scope: $ARGUMENTS (everything if empty). This skill edits documentation only, never source, tests, migrations or configuration.

1. **Baseline.** Record the commit and `git status`. Run `make verify`, `make audit` and, with disposable databases, `make test-databases`. Note failures and continue.
2. **Find what changed.** Each document names the commit it describes. Read `git log` and `git diff` from there. If little changed, limit the audit to the affected areas.
3. **Audit.** Use these agents, in parallel when more than one area is in scope:

   | Area | Agent | Document |
   | --- | --- | --- |
   | Architecture | `architecture-reviewer` | `docs/architecture.md` |
   | Features | `identity-feature-auditor` | `docs/feature-matrix.md` |
   | Database | `database-specialist`, told to report only | `docs/database-design.md` |
   | Security | `security-auditor` | `docs/security-model.md` |

4. **Confirm.** Check each new critical or high finding yourself in the code. Reproduce it in a temporary crate outside the repository where practical. Mark it as run or as read.
5. **Update the documents.** Keep existing DB-* and SEC-* numbers, and never reuse one. Remove a finding only after confirming the fix. Update the commit reference. The status of a finding goes into the release decision.
6. **Check.** `git status` must show changes only to documentation beyond what was there at the start.

Report what changed since the last audit, new and resolved findings, what could not be verified, and the most important next step.
