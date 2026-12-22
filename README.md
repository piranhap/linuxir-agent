# LinuxIR Agent

Multi-agent Linux DFIR triage that cannot modify the evidence it examines.

[![CI](https://github.com/piranhap/linuxir-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/piranhap/linuxir-agent/actions/workflows/ci.yml)
[![CodeQL](https://github.com/piranhap/linuxir-agent/actions/workflows/codeql.yml/badge.svg)](https://github.com/piranhap/linuxir-agent/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12 | 3.13](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)](pyproject.toml)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
[![docs: docz](https://img.shields.io/badge/docs-docz-informational.svg)](docs/index.md)

`linuxir` is a Python library and CLI for read-only Linux incident-response triage. You
point it at a mounted evidence tree (disk image contents, logs, memory images, packet
captures). Specialist agents then investigate in parallel: they find persistence, rebuild
the intrusion timeline, analyze memory and network captures when the tools are installed,
enrich indicators with threat intel, and answer twelve standard IR questions. The result is
a cross-linked Markdown report in an Obsidian-style vault, plus a JSONL audit trail.

It is built for incident responders and DFIR analysts who want LLM-assisted triage they
can defend: every claim cites tool output, and the evidence is provably untouched.

**Key guarantees**

- **Read-only by construction.** Every tool call the model makes goes through one
  dispatch function, `ToolGateway.dispatch()`. A Python `ConstraintEnforcer` checks each
  call *before* any subprocess or filesystem write runs. The guarantee is code at the
  dispatch layer, not a prompt instruction the model could ignore.
- **Evidence-cited findings with an auditor pass.** Each finding must quote the verbatim
  tool output it rests on. A separate auditor agent judges every finding against that
  output and drops anything the output does not support.
- **Audit trail.** Every tool call, allowed or blocked, is logged with the hypothesis that
  prompted it and its outcome. Blocked mutation attempts get a log of their own.

![Architecture](docs/architecture.svg)

```text
 Coordinator ─▶ disk / log / memory / network specialists   (parallel, each with its own gateway)
      │ iterate (--max-iterations)        │ every tool_use
      │                                   ▼
      │                      ToolGateway.dispatch()   ◀── the one chokepoint
      │                                   │
      │       ConstraintEnforcer → AuditLogger → adapter (real binary or fallback)
      ▼                                   ▼
 auditor (verify vs cited output) ─▶ IR expert (intel + MITRE + re-analysis) ─▶
 persona builder ─▶ reporter (12 IR answers) ─▶ Obsidian vault + JSONL audit
```

## Contents

- [Installation](#installation)
- [Authentication](#authentication)
- [Usage](#usage)
- [Optional and advanced](#optional-and-advanced)
- [How it works](#how-it-works)
- [Development](#development)
- [Security, contributing, license](#security-contributing-license)

## Installation

### Prerequisites

- **Python 3.12 or newer** (3.12 and 3.13 are tested).
- **[uv](https://docs.astral.sh/uv/)**: `curl -LsSf https://astral.sh/uv/install.sh | sh`
- **[just](https://github.com/casey/just)** (optional; wraps the common commands).
- **For live runs:** a Claude Pro/Max subscription with the Claude Code CLI, or an
  Anthropic API key. See [Authentication](#authentication). The offline demo needs neither.
- **Optional forensic tools.** Adapters fall back gracefully when a binary is absent: the
  tool returns a structured "unavailable" result and the analysis is reported incomplete,
  never fabricated. Install what you need:
  `tshark` (packet captures), `volatility3` (memory images), `sleuthkit`,
  `last`/`lastb`/`utmpdump`, `geoiplookup`. Zeek logs found in the evidence scope are
  parsed directly.

`linuxir` is not published to PyPI. Install it from source or from git.

### From source

```bash
git clone https://github.com/piranhap/linuxir-agent.git
cd linuxir-agent
just setup                     # or: uv sync --extra web
uv run linuxir --help
```

### As a tool

```bash
uv tool install "linuxir[web] @ git+https://github.com/piranhap/linuxir-agent"
linuxir --help
```

Drop `[web]` if you do not need the web GUI.

### Web GUI

The web GUI is a FastAPI intake form. It records a case (client, context, evidence paths)
and writes a `case-state.md` note into the vault: through the Obsidian Local REST API when
`OBSIDIAN_HOST`/`OBSIDIAN_API_KEY` are set, otherwise to a local file. It does not run the
analysis yet; run that with `linuxir analyze`.

```bash
just serve                                  # http://127.0.0.1:8080
uv run linuxir serve --host 127.0.0.1 --port 8080
```

The bind address also comes from `LINUXIR_WEB_HOST` / `LINUXIR_WEB_PORT`. The server reads
a `.env` file from the working directory without overriding variables already set.
Endpoints: `GET /`, `POST /case/new`, `GET /case/{id}/status`, `GET /cases`, `GET /healthz`.

Evidence paths submitted through the form must sit under `EVIDENCE_ROOT` (default
`./evidence`; several roots separated by `:`). A custom workspace must be a new directory
under `CASE_DIR`. Anything else is rejected with HTTP 400.

> [!WARNING]
> The web GUI has **no authentication**. Keep it on `127.0.0.1`. To reach it remotely, use
> an SSH tunnel or put it behind an authenticating reverse proxy. Never bind it to a public
> interface.

## Authentication

`linuxir analyze` reaches the model in one of three ways:

| Mode | Flag | Billing | Needs |
| --- | --- | --- | --- |
| Subscription (default) | `--auth subscription` | Your Claude Pro/Max plan limits | `claude` CLI and `CLAUDE_CODE_OAUTH_TOKEN` |
| Billed API | `--auth api` | Per token | `ANTHROPIC_API_KEY` |
| Offline demo | `--offline` | None; no network | Nothing |

**Subscription.** The subscription runtime uses the Claude Agent SDK, which shells out to
the Claude Code CLI. The forensic tools run as an in-process MCP server. Claude Code's
built-in Bash/Read/Write/Edit tools are disabled, and the `ConstraintEnforcer` still gates
every call. Mint a long-lived token on any machine with a browser, then export it on the
analysis host:

```bash
npm install -g @anthropic-ai/claude-code    # Node 18+
claude setup-token                          # prints a token
export CLAUDE_CODE_OAUTH_TOKEN="<your token>"
```

> [!IMPORTANT]
> `ANTHROPIC_API_KEY` takes precedence over the OAuth token and is billed per token. With
> `--auth subscription` the CLI removes it from its own process environment, but keep it
> out of your shell when you mean to use the subscription. Subscription credentials are
> for personal use; do not run a multi-user service on them.

**Billed API.**

```bash
export ANTHROPIC_API_KEY="<your Anthropic API key>"
uv run linuxir analyze --case cases/my-case.yaml --auth api
```

## Usage

### 1. Write a case file

```yaml
case_id: incident-042
evidence_scope:              # read-only roots; relative paths resolve from this file
  - ../evidence/compromised-server
workspace: ../out/incident-042   # writable: vault, audit, Corrections
```

For packet analysis, add an optional top-level `internal_networks` list to the case YAML.
Supply all internal CIDRs for the capture, for example `internal_networks: [10.42.0.0/16]`.
For each configured address family, addresses outside those ranges count as external.
Omit the setting if the boundary is uncertain. The IPv4 packet summary then reports
unknown direction. Zeek requires both locality flags and reports unknown direction when
they disagree with a configured boundary. Packet lengths include headers and may include
retransmissions. They cannot establish which files reached a recipient.

Memory images (`*.lime`, `*.raw`, ...) found under the evidence scope switch on the memory
agent. Packet captures (`*.pcap`, ...) or Zeek logs switch on the network agent. Mount evidence read-only as well.

### 2. Run the analysis

```bash
uv run linuxir analyze --case cases/my-case.yaml                    # subscription (default)
uv run linuxir analyze --case cases/my-case.yaml --model opus --effort high
uv run linuxir analyze --case cases/my-case.yaml --auth api --max-iterations 5
```

| Flag | Meaning |
| --- | --- |
| `--case PATH` | Case YAML file (required). |
| `--auth {subscription,api}` | Model transport. Default `subscription`. |
| `--offline` | Scripted demo client; no API calls, no key, no network. |
| `--max-iterations N` | Cap orchestration iterations (default `$MAX_ITERATIONS` or 10). Past the cap the run ends with a partial report instead of looping. |
| `--model NAME` | Model override, e.g. `opus`, `sonnet`. |
| `--effort {low,medium,high,xhigh,max}` | Reasoning effort (subscription runtime only). |

### 3. Read the output

```text
<workspace>/
├── vault/
│   ├── report.md                    # executive report (cross-linked)
│   ├── analysis-<agent>.md          # per-specialist findings
│   ├── Persona/                     # attacker-profile, timeline, narrative
│   └── Report/                      # compromise-answers (12 IR questions), ioc-ttp, recommendations
├── audit/
│   ├── tool-calls.jsonl             # every tool call, allowed or blocked, with hypothesis + outcome
│   ├── spoliation-attempts.jsonl    # blocked evidence-mutation attempts
│   └── agent-messages.jsonl         # inter-agent messages
└── Corrections/self-learning-log.md # distilled self-corrections (dropped findings, etc.)
```

### 4. Ask follow-up questions

After a live run (not `--offline`), the CLI opens an interactive QA session grounded in
the final `report.md`. It answers only from the report and the evidence the report cites.
Type `exit` or `quit` to leave.

The full operator guide, covering install, auth, runs, testing, and troubleshooting, is
[RB-0001](docs/runbook/0001-usage.md).

## Optional and advanced

### Offline demo

The demo runs the full pipeline against the bundled synthetic evidence tree with a
scripted model. It needs no network and no credentials:

```bash
just demo        # = uv run linuxir analyze --case cases/sample-case.yaml --offline
```

The demo deliberately plants an unsupported "meterpreter" claim. Its absence from the
report shows the auditor dropping it.

### Threat-intel network lookups (opt-in)

Enrichment is local-first and makes **no network calls by default**. IPs are classified
(RFC1918 vs routable) and checked against bundled Tor-exit and known-bad lists. Hashes are
checked against a local baseline, and domains against a DGA heuristic. Sending an
indicator to a third party discloses it, so external lookups need an explicit opt-in:

```bash
export LINUXIR_ALLOW_INTEL_NETWORK=1
export ABUSEIPDB_API_KEY="<your AbuseIPDB key>"   # IP reputation; hash lookups use MalwareBazaar (no key)
```

Extend the local baselines from `knowledge/`.

### Logging verbosity

The library logs through Python's `logging`, and the CLI configures it. Diagnostics go to
stderr at WARNING by default. Use `-v` for INFO, `-vv` for DEBUG, or set `--log-level LEVEL`,
which overrides `-v`. The flags work before or after the subcommand
(`linuxir -v analyze ...` or `linuxir analyze ... -vv`), and counts on both sides add up.
Product output, such as findings and paths, always prints to stdout. A one-line banner on
stderr always says which runtime a run uses, including whether it is billed.

### Other environment variables

| Variable | Effect |
| --- | --- |
| `MAX_ITERATIONS` | Default for `--max-iterations` (10). |
| `MAX_AGENT_CONCURRENCY` | Cap on parallel specialists. |
| `CASE_DIR` | Where web-GUI cases are stored (default `./out`). |
| `EVIDENCE_ROOT` | Directories the web GUI accepts evidence paths from (default `./evidence`; `:`-separated). |
| `OBSIDIAN_HOST`, `OBSIDIAN_API_KEY` | Obsidian Local REST API for vault writes (default `http://localhost:27123`; local files otherwise). |

### Real-evidence results

The project measures itself and records the results as docz investigations:

- [INV-0001](docs/investigation/0001-accuracy-report.md): the spoliation guarantee and
  auditor backstop are machine-verified and held on two real-evidence runs with zero
  mutations. Recall and false-positive rates are not quantified.
- [INV-0002](docs/investigation/0002-for577-ground-truth.md): the FOR577 run against
  the dataset owner's ground truth. The Day-2 data-theft chain was reconstructed
  correctly. The Day-1 web compromise, primary C2, privilege-escalation mechanism, and
  beaconing were missed, and one auditor-confirmed false positive was found.
- [DESIGN-0002](docs/design/0002-evidence-dataset.md): the datasets these runs used.

## How it works

The agents use an explicit `create → tool_use → dispatch → tool_result` loop
(`src/linuxir/agents/loop.py`) instead of a higher-level tool runner. That loop sends
**every** tool call through `ToolGateway.dispatch` (`src/linuxir/gateway.py`), and
`ConstraintEnforcer.check` (`src/linuxir/guardrails/constraints.py`) runs first. The
subscription runtime (`src/linuxir/agentsdk_runtime.py`) wraps the same gateway as
in-process MCP tools. The enforcer blocks a call when any of these hold:

1. the tool **name** denotes mutation (`write_`, `delete_`, `rm_`, `chmod_`, `truncate_`, ...);
2. the tool is **not in the read-only registry**;
3. a path argument resolves (via `realpath`, so `..` is neutralized) **outside the evidence scope**;
4. the `bash_readonly` escape hatch uses a non-allowlisted binary, a redirect, an in-place
   edit, or a destructive flag;
5. an **output flag** (`--output-file`, `-o`, `of=`) appears on a read-only tool.

The spoliation harness makes ten write/delete/modify attempts. It asserts that all ten
are blocked, raised as exceptions, and logged:

```bash
uv run linuxir spoliation-test        # or: uv run python -m linuxir.guardrails.spoliation_test
uv run pytest tests/integration/test_spoliation.py -q
```

The rest of the pipeline also keeps findings honest:

- **Hypothesis before execution.** Each tool call carries a required `hypothesis`, recorded
  before the tool runs and compared with its `outcome`.
- **Deterministic self-correction.** A failed, empty, or unavailable result produces a
  logged recovery hint for the model: a volatility3 retry, an empty-result pivot, or
  contradiction reconciliation.
- **Auditor.** The auditor drops unsupported findings. LOW-confidence or elevated-risk
  findings are flagged `requires_human_review`. The report lists what was dropped and why.
- **IR expert.** It does threat-intel enrichment and MITRE ATT&CK mapping, and can request
  one bounded re-analysis.

## Development

```bash
just setup           # uv sync (all extras + dev group) and install pre-commit hooks
just check           # format check, lint, typecheck, all test tiers
just release-check   # check + pip-audit, gitleaks, build, twine check, SBOM, docz validate --strict
just secrets         # gitleaks scan (needs gitleaks on PATH)
```

Tests live in `tests/{unit,integration,e2e,smoke}/` with pytest markers of the same names.
Run one tier with `just test-unit`, `just test-integration`, `just test-e2e`, or
`just test-smoke`. `just --list` shows every recipe. [AGENTS.md](AGENTS.md) has the
layout, conventions, and guardrail rules. [CONTRIBUTING.md](CONTRIBUTING.md) has the
contribution workflow. Design records live under [`docs/`](docs/index.md).

## Security, contributing, license

- **Security:** report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
  Do not open a public issue for a guardrail bypass.
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Participation is governed by the
  [Code of Conduct](CODE_OF_CONDUCT.md).
- **License:** [MIT](LICENSE).
