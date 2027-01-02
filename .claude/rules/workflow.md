# Workflow: light Scrum

## Roles

| Role | Who | Does |
| --- | --- | --- |
| Product Owner | The user | **Only they** set priorities, approve a sprint plan and close findings |
| Scrum Master | The main session | Leads and records meetings, keeps the board, removes blockers |
| Team | The main session and the agents | The tasks |

## Time

- A sprint takes 2 weeks and has one goal. A milestone is 4 sprints and has one goal.
- A sprint starts when the Product Owner approves its plan, not before.

## Tasks

- Every task has an ID, an owner, a status, acceptance criteria and evidence.
- Status: `todo`, `doing`, `blocked` (say by what), `review`, `done`.
- **`done` needs evidence and a review** by someone who did not do the task. Without both it stays in `review`. The evidence names the reviewer and where the verdict is saved.
- An existing ID stays: A-* and B-* from the release plan, and those of findings. New tasks get `T-01`, ideas `I-01`. Never use one twice.
- What is not on the board is not in the sprint. New wishes go into the backlog.

**A security finding above Low interrupts the sprint.** Tell the Product Owner at once and put it at the top of the board. What has to wait for it is shown as carried over, not hidden.

## Records

In `docs/project/`: `ROADMAP.md` (milestones), `BACKLOG.md`, `SPRINT.md` (the present board) and `sprints/NN.md` (plan, dailies, review and retro of each sprint).

- Record only what took place. No activity is written down as "no activity".
- The records are public with the repository. Name an open security finding by its ID and severity. Never write how to use it.
- A process improvement is a proposed lesson: `reporting.md` says who approves it.
