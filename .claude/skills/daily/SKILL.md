---
name: daily
description: Holds the daily for axum-identity, with a short report of what is done, next and blocked, the risks, and what needs the Product Owner. Use when the user says "Start daily" or asks for the daily or the state of the sprint.
---

# Daily

`.claude/rules/workflow.md` and `reporting.md` apply. Keep it short: this takes a minute to read.

1. **Read** `docs/project/SPRINT.md` and the last daily in `docs/project/sprints/NN.md`. Then look at git since that daily: `git log --all --since`, `git status`, branches, and the pull requests and CI runs on GitHub.
2. **Compare.** Does the board agree with that? Launch an agent only if something needs checking that you cannot see at a glance, such as `project-manager` for a board that does not add up.
3. **Report** in the chat:
   - **Done** since the last daily, with evidence
   - **Next**
   - **Blocked**, by what
   - **Risks:** also the time that is left for the goal
   - **Needs you:** each as one question
4. **Record** it: update the statuses on the board, and add a daily with the date to `sprints/NN.md`. If there was one today already, add to it.

- Nothing happened? Say **"no activity"**, and do not fill the list.
- No approved sprint? Say so first, and offer `sprint-plan`.
- Do no tasks in the daily. Commit nothing.
