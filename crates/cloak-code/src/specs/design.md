---
name: spec-design
description: How to write a spec's design.md (architecture, components, data, errors, testing)
---
Write `design.md`: how the approved requirements will be met in this codebase.

- Start with `# Design`, then these sections:
  - `## Overview`: the approach in a paragraph, and the main decisions with why.
  - `## Architecture`: where it fits; the modules or files it touches or adds (real paths from the code you read). A small diagram (Mermaid or text) if it helps.
  - `## Components and interfaces`: each piece, its responsibility, and its public functions or types.
  - `## Data models`: types, file formats, stored state; what's persisted and where.
  - `## Error handling`: what can fail, what the user sees, how to recover.
  - `## Testing strategy`: unit, integration and end-to-end tests, each tied to requirements.
- Refer to requirements by number (`Requirement 2`, `2.3`) where a decision serves one.
- Read the code first (read-only tools); follow the project's conventions. Don't write the implementation.
