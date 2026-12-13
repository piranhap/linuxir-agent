# Contributing to linuxir

Thanks for helping. `linuxir` is a read-only Linux DFIR triage library with a
thin CLI and an optional web GUI. This page covers setup, the workflow, and
the one rule that is never negotiable.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## The rule: read-only, through the gateway

`linuxir` must never change the evidence it examines.

- **Every tool call goes through `ToolGateway.dispatch()`**
  (`src/linuxir/gateway.py`), which runs `ConstraintEnforcer.check`
  (`src/linuxir/guardrails/constraints.py`) before any handler executes.
- No agent, adapter, model path, or shortcut may call a tool handler
  directly or add a second route around the gateway.
- New tools register with the gateway and get spoliation tests that prove a
  mutating call is blocked.
- Changes to `gateway.py` or `guardrails/` get the `forensic-integrity`
  label and need a written explanation in the PR of why the guarantee still
  holds.

A PR that weakens this is rejected however useful it is otherwise. If you
find a way around it, that is a security issue: see
[Reporting security issues](#reporting-security-issues).

## Development setup

You need Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), and
[just](https://just.systems/). [docz](https://github.com/donaldgifford/docz)
is needed only to write or validate docs; [gitleaks](https://github.com/gitleaks/gitleaks)
only to run the secret scan locally.

```bash
git clone https://github.com/piranhap/linuxir-agent.git
cd linuxir-agent
just setup        # uv sync (all extras + dev group) and pre-commit install
just --list       # every recipe
```

Try it offline:

```bash
uv run linuxir analyze --case cases/sample-case.yaml --offline
```

## Workflow

1. Open or pick an issue first for anything non-trivial, so the approach can
   be agreed before you write it.
2. Branch from `main`: `git switch -c <you>/<short-topic>`.
3. Commit in small, focused steps. Use a conventional-style subject:
   `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, `refactor: ...`,
   `ci: ...`, `deps: ...`. Imperative mood, under about 72 characters.
4. Run `just check` before pushing.
5. Open a pull request against `main` and fill in the template. CI must be
   green: lint, format, typecheck, tests on Python 3.12 and 3.13,
   `pip-audit`, gitleaks, `docz validate`, and build.

Dependabot opens dependency updates weekly: minor and patch updates are grouped into
one PR per ecosystem (uv, GitHub Actions) and auto-merged once the required checks
pass. Major updates come as separate PRs and need a human review and merge.

## Tests

Tests live under `tests/`, one directory per tier; `tests/conftest.py`
marks each test with its tier so `pytest -m <tier>` selects it. Synthetic evidence fixtures are
under `tests/fixtures/`.

| Tier        | Directory           | What it covers                                     | Recipe                  |
| ----------- | ------------------- | -------------------------------------------------- | ----------------------- |
| smoke       | `tests/smoke`       | fast "does it start" checks                        | `just test-smoke`       |
| unit        | `tests/unit`        | one module in isolation, fast                      | `just test-unit`        |
| integration | `tests/integration` | several modules or adapters over fixtures          | `just test-integration` |
| e2e         | `tests/e2e`         | full pipeline runs through the CLI                 | `just test-e2e`         |

`just test` runs everything; `just cov` adds a coverage report. Put a new
test in the lowest tier that can prove the behaviour. Every bug fix comes
with a test that fails without it.

## Lint, format, typecheck

```bash
just fmt          # ruff format (rewrites files)
just fmt-check    # ruff format --check
just lint         # ruff check
just typecheck    # ty
just check        # the local gate: run this before every push
```

Other gates CI also runs, available locally:

```bash
just audit        # pip-audit over the locked dependencies
just secrets      # gitleaks over the git history
just build        # sdist and wheel into dist/
just validate     # docz validate over docs/
```

### pre-commit

The [pre-commit](https://pre-commit.com/) hooks in `.pre-commit-config.yaml`
run on each commit; `just setup` installs them. To run them over every file
by hand:

```bash
uv run pre-commit run --all-files
```

## Secrets and fixtures

**Never commit a credential-shaped string, even a fake one in a fixture.**
Secret scanners cannot tell a fake key from a real one, and a fake one
trains people to ignore the alert. If a fixture needs something that looks
like a secret, generate it at test time or use an obviously non-matching
placeholder. GitHub push protection and the gitleaks CI job enforce this.
If gitleaks flags a true false positive, add a narrow, justified entry to
`.gitleaks.toml` (one rule, one path, one value shape), never a blanket
allow.

Do not commit real evidence or data from a live investigation.

## Documentation with docz

Project docs are typed records under `docs/`, managed by
[docz](https://github.com/donaldgifford/docz). Create them with the CLI so
IDs, front matter, and indexes stay consistent:

| Write a...      | When                                                                  | Command                                  |
| --------------- | --------------------------------------------------------------------- | ---------------------------------------- |
| RFC             | proposing a significant change that needs discussion first            | `docz create rfc "Title"`                |
| ADR             | recording a decision and its trade-offs (layout, dependency, policy) | `docz create adr "Title"`                |
| DESIGN          | describing how a feature or component will work in detail            | `docz create design "Title"`             |
| IMPL            | planning and tracking a multi-step implementation in phases          | `docz create impl "Title"`               |
| INV             | a research spike or accuracy investigation with a conclusion         | `docz create investigation "Title"`      |

Small fixes do not need a doc. A PR that makes a decision, changes the
architecture, or changes the read-only guardrails should link one. Run
`just validate` before pushing doc changes; CI runs `docz validate --strict`.
`docs/archive/` is frozen and not edited.

## Reporting security issues

Do not open a public issue. Report privately through
[GitHub private vulnerability reporting](https://github.com/piranhap/linuxir-agent/security/advisories/new).
See [SECURITY.md](SECURITY.md) for scope and response targets.

## License

By contributing you agree that your contributions are licensed under the
[MIT License](LICENSE).
