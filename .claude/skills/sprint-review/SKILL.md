---
name: sprint-review
description: Reviews a sprint of axum-identity at its end, with what was delivered and its evidence, what carries over, and one or two process improvements. Use at the end of a sprint or before the next plan.
argument-hint: "[sprint number]"
---

# Sprint review and retro

Sprint: $ARGUMENTS (the present one if empty)

1. **Check the board** with `project-manager`. It did not do the tasks, so it can review them.
2. **Review:**
   - Was the goal reached? Yes, no or in part, with the reason
   - Delivered: each `done` task with its evidence
   - Carried over: each other task, with its real status and why
   - Findings that interrupted the sprint
3. **Retro:** what helped and what cost time, from the dailies. **One or two improvements, no more**, each as a proposed lesson: what changes, in which file, and how one will notice that it worked. Did the improvements of the last sprint work?
4. **Show it, and ask the Product Owner** to accept the results and decide on each improvement.
5. **Record** it in `sprints/NN.md`, with the answers. Carried-over tasks go to the top of the backlog. After sprint 4 of a milestone, continue with `milestone-plan`.

Do not make a sprint look better than it was. Commit nothing.
