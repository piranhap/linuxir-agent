# LinuxIR Agent

This file is the map. Keep it short. Detail lives in each area's own
`CLAUDE.md`; history lives under `docs/`.

## Project

`linuxir` is a Python **library** for read-only Linux DFIR triage whose
first consumer is its own CLI (ADR-0001). One package, `src/linuxir`,
holds the product; `cmd/` is the thin CLI shell over it.

- **Library and CLI.** `src/linuxir/` is the product (`agents/`,
  `adapters/`, `guardrails/`, `web/`); `src/linuxir/cli.py` plus
  `cmd/linuxir/` is flags and exit codes over it.
- **Web GUI.** `src/linuxir/web/` is the FastAPI intake server; its
  static bundle is `src/linuxir/web/static/`.
- **Docs.** `docs/` holds typed records: `adr/`, `design/`, `impl/`,
  `investigation/`, `rfc/`, `runbook/`. `docs/archive/` is frozen
  pre-docz notes and is excluded from the wiki.
- **Cases and knowledge.** `cases/` holds sample case YAML;
  `knowledge/` holds local threat-intel notes.

## Build & Test

```bash
just build          # editable install (uv sync)
just test           # pytest over tests/
just validate       # docz validate over docs/ (when docz is installed)
just lint           # ruff check over src/ and tests/
just fmt            # ruff format
just ci             # lint + test
just serve          # web GUI on 127.0.0.1:8080
```

- There is no `Makefile`. `just --list` lists recipes.
- Python floor is 3.12 (`pyproject.toml`); install with
  `uv sync --extra dev --extra web`.
- Run offline with `uv run linuxir analyze --case cases/sample-case.yaml --offline`.

## Conventions

- Read-only forensics: every tool call goes through
  `ToolGateway.dispatch()` (`src/linuxir/gateway.py`), gated first by
  `ConstraintEnforcer.check` (`src/linuxir/guardrails/constraints.py`).
  No model path bypasses it.
- Tests: `tests/test_*.py` with fixtures under `tests/fixtures/`;
  run `just test`.
- Never commit a credential-shaped string, even a fake one in a fixture.
