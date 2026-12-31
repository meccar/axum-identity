---
name: sprint-plan
description: Proposes the goal and the tasks of the next sprint of axum-identity from its backlog, for the approval of the Product Owner. Use to plan or replan a sprint.
argument-hint: "[wish for the goal]"
---

# Sprint plan

Wish of the Product Owner: $ARGUMENTS

1. **Was the last sprint reviewed?** If not, run `sprint-review` first.
2. **Read** the milestone in `docs/project/ROADMAP.md`, the backlog, what was carried over, and the open findings in the release decision. Findings above Low come first.
3. **New ideas**, only if the backlog needs some: ask `business-analyst`, once for each sprint. Give it the latest results of `identity-feature-auditor`.
4. **Propose:**
   - One goal, which can be checked at the end
   - The tasks for it, in the order of the backlog, each with ID, owner, acceptance criteria and what it depends on. Say where you would leave that order, and why
   - What the Product Owner has to do personally. Only they can do it, so it limits the sprint
   - What does not fit, and the biggest risk
   Take less rather than more. How much was finished last time is the best measure.
5. **Wait for approval.** Until then, change no record. Then write the board and `sprints/NN.md`, with the date of the approval and the end 2 weeks later, and take the tasks out of the backlog.

Commit nothing.
