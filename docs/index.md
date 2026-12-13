# LinuxIR Agent docs

`linuxir` is a read-only, multi-agent Linux DFIR triage library and CLI. The project
overview, installation, and usage are in the repository `README.md`. Contributor and agent
conventions are in `AGENTS.md`.

Typed records managed with `docz` (see `.docz.yaml`):

- `adr/`: architecture decisions (includes ADR-0001, src layout and thin CLI shell).
- `design/`: design docs (includes DESIGN-0002, evidence datasets).
- `impl/`: implementation plans (includes IMPL-0002, project hardening and repo hygiene).
- `investigation/`: findings and accuracy notes (includes INV-0001, accuracy and
  integrity report, and INV-0002, FOR577 run vs. ground truth).
- `rfc/`: requests for comment.
- `runbook/`: operator notes (includes RB-0001, usage and testing guide).
- `archive/`: frozen pre-docz notes, excluded from the wiki.

`architecture.svg` is the component diagram with trust-zone labels.

Create and maintain records with the `docz` CLI (`docz create`, `docz status set`,
`docz update`, `docz validate --strict`). Do not hand-edit generated index tables.
