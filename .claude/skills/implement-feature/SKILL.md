---
name: implement-feature
description: Implements a feature or fixes a listed defect (DB-*, SEC-* or RT-*) in axum-identity from design to tests and docs, across all supported backends. Use when asked to add, build or fix crate functionality.
argument-hint: "<feature or finding ID>"
---

# Implement feature

Task: $ARGUMENTS

1. **Understand.** Read `CLAUDE.md`, the matching files in `.claude/rules/`, the matching rows in `docs/feature-matrix.md`, and any related DB-*, SEC-* or RT-* entry. RT-* findings are in `docs/security/red-team`. Read the code you will change. Check whether a known defect blocks the work.
2. **Design.** Decide the public API, errors, options, schema and backend behaviour. Follow ASP.NET Core Identity where it suits Rust. Ask the user before breaking public API, adding a dependency, or choosing between designs with lasting consequences. For work that crosses layers, consult `architecture-reviewer`.
3. **Test first where practical.** For a defect, write a test that fails because of it.
4. **Implement** in this order, skipping what does not apply:
   1. Migrations for all three backends
   2. Entity, `COLUMNS`, `bind_columns`
   3. Store trait and SQL implementation
   4. Manager trait and implementation
   5. Options, which must actually be read
   6. Exports in `src/lib.rs`, and `web` error mapping
5. **Verify.** Run `make verify`. If SQL or schema changed, run `make test-databases` too. If you cannot, say so plainly.
6. **Review.** Run `code-reviewer`. Add `security-auditor` for authentication, tokens, passwords, lockout or exposed data. Fix confirmed findings.
7. **Document**, as `.claude/rules/reporting.md` says:
   - `docs/feature-matrix.md`, and the README if its claims changed
   - `CHANGELOG.md` for everything that users notice, and `docs/upgrading.md` if they have to do something
   - The finding's entry. For RT-*, append to `docs/security/red-team/REMEDIATION_LOG.md`
   - `docs/PRODUCTION_RELEASE_DECISION.md` if the status of a finding or the verdict changes. A fix makes a finding "fixed", never "closed"

Keep to the task: mention unrelated problems, do not fix them. Do not commit unless asked.

Report what was built, API or schema changes, test results for each backend, and anything left open.
