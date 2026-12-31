---
name: finding-report
description: Template for a report with findings about axum-identity, from a review, an audit or an attack. Use whenever findings are returned or saved.
---

# Finding report

Use this structure. Severity, evidence and IDs follow `.claude/rules/reporting.md`. Leave no field out: write "unknown" or "none".

```markdown
# <Topic>: <review, audit or attack>

- **Date:** YYYY-MM-DD
- **Commit:** <full hash>, and uncommitted changes if any
- **Scope:** <files, area or claims looked at; databases and feature sets>
- **Verdict:** <one sentence>

## Findings

### <ID>: <title>

- **Severity:** <critical, high, medium, low or informational>
- **Where:** `path/to/file.rs:123`
- **Preconditions:** <what an attacker or caller needs>
- **Evidence:** RUN `<command>`: <the output that decides it>. Or READ: <the path through the code>
- **Fix:** <the smallest change>

## Not tested

- <what, and why>

## Proposed lessons

- <mistake or useful technique>. Evidence: <what showed it>. Belongs in: `<file>`
```

- Order the findings by severity. With no findings, write "None found", which does not mean that there are none.
- Use the ID that a known finding already has. Number new ones `NEW-1`, `NEW-2`: the main session gives them their final ID.
- "Not tested" is never empty. "Proposed lessons" may be "none", and always comes last.
- An agent may add fields and sections, but not rename or drop any.
