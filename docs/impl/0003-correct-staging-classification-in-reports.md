---
id: IMPL-0003
title: "Correct staging classification in reports"
status: Completed
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD024 MD025 MD041 -->

# IMPL-0003: Correct staging classification in reports

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Objective](#objective)
- [Scope](#scope)
  - [In Scope](#in-scope)
  - [Out of Scope](#out-of-scope)
- [Implementation Phases](#implementation-phases)
  - [Phase 1: Reproduce](#phase-1-reproduce)
    - [Tasks](#tasks)
    - [Success Criteria](#success-criteria)
  - [Phase 2: Correct classification](#phase-2-correct-classification)
    - [Tasks](#tasks-1)
    - [Success Criteria](#success-criteria-1)
  - [Phase 3: Verify](#phase-3-verify)
    - [Tasks](#tasks-2)
    - [Success Criteria](#success-criteria-2)
- [File Changes](#file-changes)
- [Testing Plan](#testing-plan)
- [Dependencies](#dependencies)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:objective:start-->
## Objective

Implement DESIGN-0003 in the shared reporter classifier.

<!--docz:objective:end-->

<!--docz:scope:start-->
## Scope

<!--docz:in-scope:start-->
### In Scope

- Local archive and encryption indicators.

<!--docz:in-scope:end-->

<!--docz:out-of-scope:start-->
### Out of Scope

- Transfer attribution and network baselines.

<!--docz:out-of-scope:end-->
<!--docz:scope:end-->

## Implementation Phases

Each phase builds on the previous one. A phase is complete when all its tasks
are checked off and its success criteria are met.

---

<!--docz:phase:start-->
### Phase 1: Reproduce

<!-- Describe what this phase establishes. Focus on the internal
     building blocks that later phases depend on. -->

<!--docz:tasks:start-->
#### Tasks

- [x] Add the archive-only report test

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- The test fails on the original classifier.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 2: Correct classification

<!-- Describe what this phase delivers to users. -->

<!--docz:tasks:start-->
#### Tasks

- [x] Remove staging indicators

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- An archive alone yields the unconfirmed answer.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 3: Verify

<!-- Harden, test, and prepare for release. -->

<!--docz:tasks:start-->
#### Tasks

- [x] Run reporter tests

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- The transfer case still yields an affirmative answer.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:file-changes:start-->
## File Changes

| File | Action | Description |
| --- | --- | --- |
| `src/linuxir/agents/reporter.py` | Modify | Narrow the shared classification rule. |
| `tests/unit/test_reporter.py` | Modify | Exercise the complete report answer. |

<!--docz:file-changes:end-->

<!--docz:testing:start-->
## Testing Plan

- [x] Exercise the archive-only case and the existing transfer case.

<!--docz:testing:end-->

<!--docz:dependencies:start-->
## Dependencies

The existing offline reporter test harness.

<!--docz:dependencies:end-->

<!--docz:references:start-->
## References

DESIGN-0003 and INV-0003.

<!--docz:references:end-->
