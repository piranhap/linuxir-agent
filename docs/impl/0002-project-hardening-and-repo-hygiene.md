---
id: IMPL-0002
title: "Project hardening and repo hygiene"
status: In Progress
author: Piranha
created: 2026-12-13
---

<!-- markdownlint-disable-file MD024 MD025 MD041 -->

# IMPL-0002: Project hardening and repo hygiene

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Objective](#objective)
- [Scope](#scope)
  - [In Scope](#in-scope)
  - [Out of Scope](#out-of-scope)
- [Implementation Phases](#implementation-phases)
  - [Phase 1: Python toolchain](#phase-1-python-toolchain)
    - [Tasks](#tasks)
    - [Success Criteria](#success-criteria)
  - [Phase 2: Test tiers](#phase-2-test-tiers)
    - [Tasks](#tasks-1)
    - [Success Criteria](#success-criteria-1)
  - [Phase 3: GitHub automation and policy](#phase-3-github-automation-and-policy)
    - [Tasks](#tasks-2)
    - [Success Criteria](#success-criteria-2)
  - [Phase 4: README and agent docs](#phase-4-readme-and-agent-docs)
    - [Tasks](#tasks-3)
    - [Success Criteria](#success-criteria-3)
  - [Phase 5: Integrate and configure GitHub](#phase-5-integrate-and-configure-github)
    - [Tasks](#tasks-4)
    - [Success Criteria](#success-criteria-4)
- [File Changes](#file-changes)
- [Testing Plan](#testing-plan)
- [Dependencies](#dependencies)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:objective:start-->
## Objective

Move `linuxir` from a hackathon submission to a maintained project: a
reproducible toolchain, tiered tests, CI with supply-chain and secret
scanning, contributor and security policy, and docs an agent can act on.

**Implements:** [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md) (layout stays as decided)

<!--docz:objective:end-->

<!--docz:scope:start-->
## Scope

Applicability of each requested practice, checked against the repo on
2026-12-13:

| Practice | State before | Action |
| --- | --- | --- |
| VCS | git, public GitHub repo, `main` default | Keep; add PR template and labeler |
| Project layout | src layout (ADR-0001) | Keep; document in `AGENTS.md` |
| Python version | `requires-python >=3.12` | Add `.python-version`, classifiers, CI matrix 3.12/3.13 |
| Dependency management | uv + `uv.lock`; dev deps as an extra | Move dev tools to `[dependency-groups]` |
| setup/check/test/build/release-check | `just` has `build` (= sync), `test`, `lint`, `ci` | Add as `just` recipes (repo uses `just`, not make) |
| README | hackathon framing | Rewrite: intro, install/deploy, usage, optional; badges |
| Topics / description | none / hackathon text | Set with `gh repo edit` |
| License | MIT, in `pyproject.toml` | Already done; add trove classifier |
| Unit/integration/e2e/smoke tests | 17 flat test files | Split into tiers with markers; add smoke and e2e |
| Lint / format | ruff via `uvx`, no config | Pin ruff, configure in `pyproject.toml` |
| Type checking | none | Add `ty` |
| pre-commit | none | `.pre-commit-config.yaml` (ruff, gitleaks, hygiene, uv-lock) |
| Logging | `print` in CLI and library | `logging` in the library, CLI configures it |
| SECURITY.md | none | Add, with private vulnerability reporting |
| Dependabot vs Renovate | neither | Dependabot (native; no app install) for uv + actions |
| pip-audit | none | `just audit` and CI job |
| Secret scanning / push protection | enabled on GitHub | Keep; add gitleaks in pre-commit and CI (TruffleHog not added: one scanner) |
| CodeQL | none | Workflow for Python and Actions |
| SBOM (CycloneDX) | none | `just sbom`; attached to releases |
| CONTRIBUTING / Code of Conduct | none | Add |
| PR labelling | labels exist, no automation | `actions/labeler` by path |
| AGENTS.md / CLAUDE.md | CLAUDE.md map only | `AGENTS.md` canonical; `CLAUDE.md` points to it |
| docz config | `.docz.yaml`, validate passes strict | Run `docz validate --strict` in CI |

<!--docz:in-scope:start-->
### In Scope

- Everything marked with an action in the table above.

<!--docz:in-scope:end-->

<!--docz:out-of-scope:start-->
### Out of Scope

- Publishing to PyPI (the release workflow builds and attaches artifacts only).
- A Makefile: the repository's task runner is `just`.
- Renovate and TruffleHog (Dependabot and gitleaks cover the same need).
- Branch protection rules (repository admin settings, not files).

<!--docz:out-of-scope:end-->
<!--docz:scope:end-->

## Implementation Phases

Phases 1–4 run in parallel, each owning a disjoint set of files. Phase 5
integrates them.

---

<!--docz:phase:start-->
### Phase 1: Python toolchain

Owns `pyproject.toml`, `uv.lock`, `.python-version`, `justfile`,
`linuxir.just`, `.pre-commit-config.yaml`, and `src/`.

<!--docz:tasks:start-->
#### Tasks

- [x] Dev tools in `[dependency-groups]`: pytest, ruff, ty, pip-audit, cyclonedx-bom, pre-commit
- [x] ruff, ty, and pytest (markers, `--strict-markers`) configured in `pyproject.toml`
- [x] `just` recipes: setup, fmt, fmt-check, lint, typecheck, test, test-unit, test-integration, test-e2e, test-smoke, audit, secrets, sbom, build, check, release-check
- [x] `.pre-commit-config.yaml`
- [x] `logging` in the library; CLI sets level from `-v`/`--log-level`
- [x] ruff and ty clean over `src/`

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- `just check` and `just release-check` pass locally.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 2: Test tiers

Owns `tests/`.

<!--docz:tasks:start-->
#### Tasks

- [x] Split tests into `tests/unit`, `tests/integration`, `tests/e2e`, `tests/smoke`
- [x] Auto-apply the tier marker by directory in `tests/conftest.py`
- [x] Add smoke tests (import, CLI `--help`, web app starts)
- [x] Add an e2e test of the offline pipeline through the CLI

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- `pytest -m <tier>` selects each tier; the full suite passes.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 3: GitHub automation and policy

Owns `.github/`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`.

<!--docz:tasks:start-->
#### Tasks

- [x] CI workflow: lint, format check, typecheck, test matrix, pip-audit, gitleaks, docz validate, build
- [x] CodeQL workflow
- [x] Release workflow: build, CycloneDX SBOM, GitHub Release assets
- [x] Dependabot for uv and GitHub Actions
- [x] PR labeler, PR template
- [x] SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- Workflows pass `actionlint`; actions pinned to commit SHAs.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 4: README and agent docs

Owns `README.md`, `AGENTS.md`, `CLAUDE.md`, `docs/index.md`.

<!--docz:tasks:start-->
#### Tasks

- [x] README: badges, intro, installation / deploy, usage, optional features
- [x] AGENTS.md: commands, layout, conventions, guardrail rules
- [x] CLAUDE.md: import AGENTS.md, keep Claude-specific notes

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- Every command in README and AGENTS.md exists in `justfile`/`linuxir.just`.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 5: Integrate and configure GitHub

<!--docz:tasks:start-->
#### Tasks

- [x] Run `just release-check` over the combined tree
- [x] Set repo topics and description; enable Dependabot security updates
- [x] `docz validate --strict`

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- All gates pass on the combined tree.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:file-changes:start-->
## File Changes

| File | Action | Description |
| ---- | ------ | ----------- |
| `pyproject.toml`, `uv.lock`, `.python-version` | Modify / Create | Toolchain |
| `justfile`, `linuxir.just` | Modify | Recipes |
| `.pre-commit-config.yaml` | Create | Hooks |
| `tests/**` | Move / Create | Tiers |
| `.github/**` | Create | CI, CodeQL, release, Dependabot, labeler |
| `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `AGENTS.md` | Create | Policy and agent docs |
| `README.md`, `CLAUDE.md` | Modify | Project docs |

<!--docz:file-changes:end-->

<!--docz:testing:start-->
## Testing Plan

- [x] `just check` (format check, lint, typecheck, all test tiers)
- [x] `just release-check` (check, audit, secrets, build, SBOM, docz validate)

<!--docz:testing:end-->

<!--docz:dependencies:start-->
## Dependencies

- `just`, `uv`, `docz` on the developer machine; `gitleaks` for `just secrets`.

<!--docz:dependencies:end-->

<!--docz:references:start-->
## References

- [ADR-0001](../adr/0001-src-layout-and-thin-cli-shell.md)
- [RB-0001](../runbook/0001-usage.md)

<!--docz:references:end-->
