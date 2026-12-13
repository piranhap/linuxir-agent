# DESIGN-0001: docz-style repo layout for linuxir

status: Implemented
date: 2026-12-13

## Layout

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
