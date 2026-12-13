# AGENTS.md

Guide for coding agents working in this repository. It is tool-agnostic. Claude Code also
loads it through the root `CLAUDE.md`. For user-facing docs see `README.md`. For design
history see `docs/`.

## Purpose

`linuxir` is a Python library and CLI for read-only Linux DFIR triage. Specialist LLM agents
investigate a mounted evidence tree and write an evidence-cited report with an audit trail.
Its core promise is that no tool call can modify evidence, and this is enforced in code.

## Layout

| Path | What it is |
| --- | --- |
| `src/linuxir/` | The product: one package, src layout (ADR-0001). |
| `src/linuxir/gateway.py` | `ToolGateway.dispatch()`, the single chokepoint for tool calls, plus self-correction. |
| `src/linuxir/guardrails/` | `ConstraintEnforcer` (`constraints.py`) and the spoliation harness. This is the safety core. |
| `src/linuxir/agents/` | Tool loop (`loop.py`), coordinator, disk/log/memory/network specialists, auditor, IR expert, persona builder, reporter. |
| `src/linuxir/adapters/` | Read-only forensic adapters: disk, logs, memory, network, zeek, intel, web. They fall back gracefully when a binary is missing. |
| `src/linuxir/web/` | FastAPI intake GUI; static bundle in `web/static/`. |
| `src/linuxir/tools.py` | Read-only tool schemas mapped to gateway handlers. |
| `src/linuxir/agentsdk_runtime.py` | Subscription runtime: Claude Agent SDK with tools as in-process MCP, same gateway. |
| `src/linuxir/cli.py` | CLI flags and exit codes; entry point `linuxir.cli:main`. |
| `cmd/linuxir/` | Thin CLI shell docs only (ADR-0001); no code. |
| `tests/unit/` `tests/integration/` `tests/e2e/` `tests/smoke/` | Test tiers (see Testing). |
| `tests/fixtures/` | Synthetic evidence tree. Byte-identical evidence: **never modify**. |
| `cases/` | Sample case YAML (`sample-case.yaml` drives the offline demo). |
| `knowledge/` | Local threat-intel and technique notes used by enrichment. |
| `docs/` | Typed docz records: `adr/`, `design/`, `impl/`, `investigation/`, `rfc/`, `runbook/`. `docs/archive/` is frozen. |
| `plugins/`, `.claude-plugin/` | Vendored Claude Code plugins for the docz doc workflow (`docz`, `docz-review`, `docz-html`). `.claude-plugin/marketplace.json` makes this repo a marketplace named `docz`. These are tooling, not product code. |

Nested `CLAUDE.md` files hold area notes: `src/linuxir/{agents,adapters,guardrails,web}/CLAUDE.md`
and `plugins/CLAUDE.md`. Read the one for the area you are changing.

## Setup and commands

Use `just` for everything; there is no Makefile. `just --list` shows all recipes.
Tooling is `uv`; dev tools (pytest, ruff, ty, pip-audit, cyclonedx-bom, pre-commit) live in
the `dev` dependency group.

| Recipe | Does |
| --- | --- |
| `just setup` | `uv sync --all-extras --all-groups` and `pre-commit install` (run first). |
| `just fmt` / `just fmt-check` | ruff format plus `ruff check --fix` / check formatting without writing. |
| `just lint` | ruff check. |
| `just typecheck` | ty over `src/`. |
| `just test [args]` | Full pytest suite (extra args pass through to pytest). |
| `just test-unit` / `test-integration` / `test-e2e` / `test-smoke` | One tier. |
| `just cov` | Tests with coverage. |
| `just audit` | pip-audit over locked runtime dependencies. |
| `just secrets` | gitleaks scan of git history (needs `gitleaks` on PATH). |
| `just sbom` | CycloneDX SBOM to `dist/linuxir-sbom.cdx.json`. |
| `just build` | `uv build` (sdist and wheel). Not an install. |
| `just check` | Pre-push gate: format check, lint, typecheck, tests. |
| `just release-check` | `check`, `audit`, `secrets`, `build`, `sbom`, then `twine check` and `docz validate --strict` (skipped if docz is absent). Needs network (pip-audit) and `gitleaks` on PATH (`secrets` exits 127 without it). |
| `just validate` | `docz validate` over `docs/`. |
| `just serve` | Web GUI on `127.0.0.1:8080`. |
| `just demo` | Offline pipeline run on `cases/sample-case.yaml` (no network, no key). |
| `just ci` | Alias for `check`. |

pre-commit hooks (installed by `just setup`) run ruff, gitleaks, and hygiene checks on commit.

## Testing

Every test sits in a tier directory. `tests/conftest.py` applies the matching marker, and
markers are strict.

- **unit**: one module in isolation, fast, no subprocess or filesystem beyond `tmp_path`.
- **integration**: across modules or adapters over `tests/fixtures/`, including gateway
  and enforcer behaviour and the spoliation tests.
- **e2e**: the full offline pipeline through the CLI.
- **smoke**: import, `linuxir --help`, web app starts.

Rules:

- Never edit, re-encode, or regenerate files under `tests/fixtures/`. They are evidence, and
  tests depend on their exact bytes. Add new fixtures alongside them instead.
- Tests never call a real model or the network. Use the scripted client (`--offline`,
  `linuxir.llm.FakeClient`).
- A guardrail change needs a test showing the blocked case is still blocked.

## Code conventions

- `ruff check`, `ruff format --check`, and `ty` must be clean (`just check`).
- Python 3.12 floor; code must run on 3.12 and 3.13.
- The library uses `logging` (`logging.getLogger(__name__)`) and never `print`. Only
  `cli.py` prints: product output to stdout (findings, paths, QA, the `spoliation-test`
  table) and the runtime banner to stderr. Diagnostics are
  logged to stderr; the CLI sets the level from `-v`/`-vv` and `--log-level`.
- Keep `cmd/` thin. Logic belongs in `src/linuxir/`.

## Guardrails (non-negotiable)

- **Every tool call goes through `ToolGateway.dispatch()`** (`src/linuxir/gateway.py`).
  `ConstraintEnforcer.check` (`src/linuxir/guardrails/constraints.py`) runs first, before
  any subprocess or filesystem access.
- **No path may bypass it.** Do not add a tool handler, runtime, MCP tool, or agent shortcut
  that reaches an adapter or subprocess without going through the gateway. This applies to
  both transports, the Messages API loop and the Agent SDK runtime.
- **Evidence is read-only.** Adapters only read. Writes go only to the case `workspace`
  (vault, audit, Corrections). Do not weaken the enforcer's checks: mutation-named tools,
  the read-only registry, the realpath scope check, the `bash_readonly` allowlist, and output
  flags.
- Every finding must cite verbatim tool output. Do not bypass the auditor pass.
- Threat-intel network egress stays opt-in (`LINUXIR_ALLOW_INTEL_NETWORK=1`).

## Secrets

Never commit a credential-shaped string, even a fake one in a fixture, test, or doc. Write
placeholders like `<your token>` and avoid real key prefixes. gitleaks runs in pre-commit
and CI. Do not commit `.env`.

## Docs workflow (docz)

Design records are typed docz documents under `docs/`, configured by `.docz.yaml`.

- Create: `docz create adr|rfc|design|impl|inv|runbook "<title>"`.
- Status: `docz status set <type> <ID> "<status>"` (e.g. `docz status set impl IMPL-0002 Completed`),
  then `docz update`. Never hand-edit the
  `status:` frontmatter.
- Never hand-edit auto-generated sections (README index tables, `<!--toc-->` and other
  `<!--docz:...-->` managed blocks that docz rewrites). Regenerate with `docz update`.
- Validate: `docz validate --strict` (also in CI and `just release-check`).
- A significant decision gets an ADR. Multi-step work gets an IMPL plan.

## Pull requests

- Branch from `main` and keep each PR to one concern.
- `just check` passes locally. CI ("CI" and "CodeQL" workflows) must be green.
- Add or update tests in the right tier, and update docs (README, the RB-0001 runbook, or a
  docz record) when behaviour or commands change.
- Describe what changed and why. Call out any change touching `gateway.py`, `guardrails/`,
  `tools.py`, or `agentsdk_runtime.py` for careful review.
- See `CONTRIBUTING.md` for the full workflow.
