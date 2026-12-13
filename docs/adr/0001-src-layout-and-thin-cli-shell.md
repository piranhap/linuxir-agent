---
id: ADR-0001
title: "src/linuxir as the single product core; cmd as a thin CLI shell"
status: Accepted
author: Piranha
created: 2026-12-13
---

<!-- markdownlint-disable-file MD025 MD041 -->

# ADR-0001: src/linuxir as the single product core; cmd as a thin CLI shell

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Summary](#summary)
- [Context](#context)
- [Decision](#decision)
- [Consequences](#consequences)
  - [Positive](#positive)
  - [Negative](#negative)
  - [Neutral](#neutral)
- [Alternatives Considered](#alternatives-considered)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:summary:start-->
## Summary

`linuxir` is one Python library under `src/linuxir/` whose first consumer is
its own CLI. `cmd/linuxir/` records the thin CLI shell, and `docs/` holds
typed docz records.

<!--docz:summary:end-->

<!--docz:context:start-->
## Context

The repo was a flat `linuxir/` package with the CLI, agents, adapters,
guardrails, and web server mixed together and no typed docs.

<!--docz:context:end-->

<!--docz:decision:start-->
## Decision

- `src/linuxir/` (src layout) is the product core.
- `cmd/linuxir/` documents the thin CLI shell; the installed script maps
  to `linuxir.cli:main`.
- `docs/` holds typed docz records (`adr/`, `design/`, `impl/`,
  `investigation/`, `rfc/`, `runbook/`).

<!--docz:decision:end-->

<!--docz:consequences:start-->
## Consequences

<!--docz:positive:start-->
### Positive

- The product is one package; the CLI is flags and exit codes over it.

<!--docz:positive:end-->

<!--docz:negative:start-->
### Negative

<!--docz:negative:end-->

<!--docz:neutral:start-->
### Neutral

- Imports stay `import linuxir.*`; packaging uses `package-dir = "src"`.

<!--docz:neutral:end-->
<!--docz:consequences:end-->

<!--docz:alternatives:start-->
## Alternatives Considered

<!-- What other options were evaluated? -->

<!--docz:alternatives:end-->

<!--docz:references:start-->
## References

- [DESIGN-0001](../design/0001-docz-style-layout.md) — the resulting layout
- [IMPL-0001](../impl/0001-docz-style-migration.md) — the migration

<!--docz:references:end-->
