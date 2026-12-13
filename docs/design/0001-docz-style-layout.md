---
id: DESIGN-0001
title: "docz-style repo layout for linuxir"
status: Implemented
author: Piranha
created: 2026-12-13
---

<!-- markdownlint-disable-file MD025 MD041 -->

# DESIGN-0001: docz-style repo layout for linuxir

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Overview](#overview)
- [Goals and Non-Goals](#goals-and-non-goals)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Background](#background)
- [Detailed Design](#detailed-design)
- [API / Interface Changes](#api--interface-changes)
- [Data Model](#data-model)
- [Testing Strategy](#testing-strategy)
- [Migration / Rollout Plan](#migration--rollout-plan)
- [Open Questions](#open-questions)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:overview:start-->
## Overview

The directory layout that implements [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md):
one product package under `src/linuxir/`, a thin CLI shell, and typed docz
records under `docs/`.

<!--docz:overview:end-->

## Goals and Non-Goals

<!--docz:goals:start-->
### Goals

- One product package (`src/linuxir/`) with the CLI as a thin shell over it.
- Typed, docz-managed docs under `docs/`.

<!--docz:goals:end-->

<!--docz:non-goals:start-->
### Non-Goals

<!--docz:non-goals:end-->

<!--docz:background:start-->
## Background

See the context in [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md).

<!--docz:background:end-->

<!--docz:detailed-design:start-->
## Detailed Design

```text
src/linuxir/      product (agents/, adapters/, guardrails/, web/)
cmd/linuxir/      thin CLI shell docs (entry: linuxir.cli:main)
tests/fixtures/   evidence fixtures
cases/            sample case YAML
knowledge/        local intel notes
docs/             adr/ design/ impl/ investigation/ rfc/ runbook/ archive/
```

Root map and rules: `CLAUDE.md`; per-area detail in each `CLAUDE.md`;
tasks in `justfile` + `linuxir.just`; docs config in `.docz.yaml`;
site nav in `mkdocs.yml`.

<!--docz:detailed-design:end-->

<!--docz:api-changes:start-->
## API / Interface Changes

The installed `linuxir` script maps to `linuxir.cli:main`; imports stay
`import linuxir.*`.

<!--docz:api-changes:end-->

<!--docz:data-model:start-->
## Data Model

<!-- Schema changes, storage considerations -->

<!--docz:data-model:end-->

<!--docz:testing:start-->
## Testing Strategy

`just test` (pytest) confirms imports still resolve after the move.

<!--docz:testing:end-->

<!--docz:rollout:start-->
## Migration / Rollout Plan

See [IMPL-0001](../impl/0001-docz-style-migration.md).

<!--docz:rollout:end-->

<!--docz:open-questions:start-->
## Open Questions

<!-- Unresolved decisions or areas needing further investigation -->

<!--docz:open-questions:end-->

<!--docz:references:start-->
## References

- [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md)
- [IMPL-0001](../impl/0001-docz-style-migration.md)

<!--docz:references:end-->
