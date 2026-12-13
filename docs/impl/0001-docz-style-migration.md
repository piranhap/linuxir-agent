# IMPL-0001: migrate to docz-style layout

status: Completed
date: 2026-12-13

## Steps

1. Move `linuxir/` to `src/linuxir/`; set hatch `package-dir = "src"`.
2. Add `cmd/linuxir/README.md` as the thin-shell record.
3. Add root `CLAUDE.md`, per-area `CLAUDE.md`, `justfile`,
   `linuxir.just`, `.docz.yaml`, `mkdocs.yml`, `docs/index.md`.
4. Sort existing notes into `docs/runbook/`, `docs/investigation/`,
   `docs/design/`, `docs/archive/`; record ADR-0001 and DESIGN-0001.
5. Run `just test` (pytest) to confirm imports still resolve.
