---
id: IMPL-0001
title: "migrate to docz-style layout"
status: Completed
author: Piranha
created: 2026-12-13
---

<!-- markdownlint-disable-file MD024 MD025 MD041 -->

# IMPL-0001: migrate to docz-style layout

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Objective](#objective)
- [Scope](#scope)
  - [In Scope](#in-scope)
  - [Out of Scope](#out-of-scope)
- [Implementation Phases](#implementation-phases)
  - [Phase 1: Move the package and record the layout](#phase-1-move-the-package-and-record-the-layout)
    - [Tasks](#tasks)
    - [Success Criteria](#success-criteria)
- [File Changes](#file-changes)
- [Testing Plan](#testing-plan)
- [Dependencies](#dependencies)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:objective:start-->
## Objective

Move the flat `linuxir/` package to the src layout and sort the existing
notes into typed docz records.

**Implements:** [DESIGN-0001](../design/0001-docz-style-layout.md)

<!--docz:objective:end-->

<!--docz:scope:start-->
## Scope

<!--docz:in-scope:start-->
### In Scope

- Package move to `src/linuxir/`.
- Repo map, task runner, docz and mkdocs config.
- Sorting existing notes into `docs/`.

<!--docz:in-scope:end-->

<!--docz:out-of-scope:start-->
### Out of Scope

<!--docz:out-of-scope:end-->
<!--docz:scope:end-->

## Implementation Phases

---

<!--docz:phase:start-->
### Phase 1: Move the package and record the layout

<!--docz:tasks:start-->
#### Tasks

- [x] Move `linuxir/` to `src/linuxir/`; set hatch `package-dir = "src"`.
- [x] Add `cmd/linuxir/README.md` as the thin-shell record.
- [x] Add root `CLAUDE.md`, per-area `CLAUDE.md`, `justfile`,
  `linuxir.just`, `.docz.yaml`, `mkdocs.yml`, `docs/index.md`.
- [x] Sort existing notes into `docs/runbook/`, `docs/investigation/`,
  `docs/design/`, `docs/archive/`; record ADR-0001 and DESIGN-0001.
- [x] Run `just test` (pytest) to confirm imports still resolve.

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- `just test` passes with imports resolving from `src/linuxir/`.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:file-changes:start-->
## File Changes

| File | Action | Description |
| ---- | ------ | ----------- |
| `src/linuxir/` | Move | Package moved from `linuxir/` |
| `cmd/linuxir/README.md` | Create | Thin-shell record |
| `CLAUDE.md`, `justfile`, `linuxir.just` | Create | Repo map and tasks |
| `.docz.yaml`, `mkdocs.yml`, `docs/index.md` | Create | Docs config and wiki |

<!--docz:file-changes:end-->

<!--docz:testing:start-->
## Testing Plan

- [x] `just test` (pytest) after the move

<!--docz:testing:end-->

<!--docz:dependencies:start-->
## Dependencies

<!-- External dependencies, blocking work, prerequisites -->

<!--docz:dependencies:end-->

<!--docz:references:start-->
## References

- [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md)
- [DESIGN-0001](../design/0001-docz-style-layout.md)

<!--docz:references:end-->
