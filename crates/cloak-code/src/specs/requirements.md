---
name: spec-requirements
description: How to write a spec's requirements.md (user stories with EARS acceptance criteria)
---
Write `requirements.md`: what the feature must do, not how.

- Start with `# Requirements`, then a short `## Introduction`: the problem, who it's for, what is out of scope.
- Then one `### Requirement N: <name>` section per requirement, numbered from 1, each with:
  - **User story:** As a <role>, I want <capability>, so that <benefit>.
  - **Acceptance criteria**, numbered `N.1`, `N.2`, … in EARS form:
    - `WHEN <event> THEN THE SYSTEM SHALL <response>`
    - `IF <precondition> THEN THE SYSTEM SHALL <response>`
    - `WHILE <state> THE SYSTEM SHALL <response>`
    - `WHERE <feature is included> THE SYSTEM SHALL <response>`
    - `THE SYSTEM SHALL <response>` (always)
- Cover the unhappy paths: errors, empty input, limits, permissions.
- Each criterion is testable on its own. Plain words; no design or code yet.
- Read the code first (read-only tools) so the requirements fit what exists.

Skeleton:

```markdown
# Requirements

## Introduction

<problem, users, scope>

### Requirement 1: <name>

**User story:** As a <role>, I want <capability>, so that <benefit>.

#### Acceptance criteria

1. WHEN <event> THEN THE SYSTEM SHALL <response>
2. IF <precondition> THEN THE SYSTEM SHALL <response>
```
