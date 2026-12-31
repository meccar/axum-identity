---
name: security-review
description: Security review of pending changes in axum-identity, or of a named file or area, against the project's security model. Use before merging changes to authentication, passwords, tokens, lockout, SQL or HTTP responses.
argument-hint: "[path, area or git range]"
---

# Security review

Target: $ARGUMENTS. If empty, review uncommitted changes; if there are none, review the current branch against its merge base with `develop`. On `develop` itself, compare with the state of `develop` on GitHub.

This skill reports only. Do not fix anything unless the user asks.

1. **Scope.** List the changed files and which assets in `docs/security-model.md` they affect. If the change has no security impact, say so and stop.
2. **Audit.** Give `security-auditor` the target and that context. For SQL or schema changes, also ask `database-specialist` for a report-only check that the control works on all three backends.
3. **Confirm.** Trace each finding in the code yourself. For critical and high ones, reproduce it in a temporary crate outside the repository where practical. Drop what you cannot support.
4. **Compare** with the SEC-*, DB-* and RT-* findings: new, already known, made worse, or fixed.
5. **Check tests.** Each changed control needs a test for the attack it prevents.

Report in this order:

- Verdict: safe to merge, or not
- New findings, with the `finding-report` template
- Known findings this change affects
- Missing tests, and anything not checked

Do not print real credentials, hashes or tokens.
