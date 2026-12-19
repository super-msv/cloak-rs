---
name: spec-tasks
description: How to write a spec's tasks.md (a numbered checklist linked to requirements)
---
Write `tasks.md`: the approved design as a checklist of small coding tasks, in order.

- Start with `# Tasks`, then one checkbox line per task, numbered from 1: `- [ ] 1. <what to do>`.
- Sub-tasks go under their task, indented two spaces and numbered `1.1`, `1.2`: `  - [ ] 1.1 <what to do>`.
- Under each task, indented bullets: the details (files, functions, tests), then the requirements it serves as `- _Requirements: 1.1, 2.3_`.
- Each task is one focused change that a developer (or an agent with only the spec to go on) can finish and test on its own, building on the tasks before it. Tests go with the code they test.
- Tasks that don't depend on each other and touch different files may run at the same time: end their titles with `[P]`. Only mark tasks that are next to each other.
- A task that a particular agent should do names it in a detail line, `- agent: NAME`, using only the agents the session has (the `task` tool lists them; the default is `general`).
- Only coding work: no deployment, user testing or meetings.
- Every requirement is covered by at least one task.

Skeleton:

```markdown
# Tasks

- [ ] 1. <first task>
  - <details>
  - _Requirements: 1.1_
- [ ] 2. <a task with sub-tasks>
  - [ ] 2.1 <sub-task> [P]
    - _Requirements: 2.1_
  - [ ] 2.2 <sub-task> [P]
    - _Requirements: 2.2_
- [ ] 3. <last task>
  - _Requirements: 1.2_
```
