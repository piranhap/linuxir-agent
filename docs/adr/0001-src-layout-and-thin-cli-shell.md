# ADR-0001: src/linuxir as the single product core; cmd as a thin CLI shell

status: Accepted
date: 2026-12-13

## Context

The repo was a flat `linuxir/` package with the CLI, agents, adapters,
guardrails, and web server mixed together and no typed docs.

## Decision

- `src/linuxir/` (src layout) is the product core.
- `cmd/linuxir/` documents the thin CLI shell; the installed script maps
  to `linuxir.cli:main`.
- `docs/` holds typed docz records (`adr/`, `design/`, `impl/`,
  `investigation/`, `rfc/`, `runbook/`).

## Consequences

Imports stay `import linuxir.*`; packaging uses `package-dir = "src"`.
