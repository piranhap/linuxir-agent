---
id: RB-0001
title: "LinuxIR Agent — Usage & Testing Guide"
status: Active
author: Piranha
created: 2026-06-13
---

<!-- markdownlint-disable-file MD024 MD025 MD041 -->

# RB-0001: LinuxIR Agent — Usage & Testing Guide

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Last Verified](#last-verified)
- [Overview](#overview)
- [When to Use](#when-to-use)
- [Prerequisites](#prerequisites)
- [Procedures](#procedures)
  - [Procedure 1: Install](#procedure-1-install)
    - [Steps](#steps)
    - [Verification](#verification)
    - [Rollback](#rollback)
  - [Procedure 2: Authenticate](#procedure-2-authenticate)
    - [Steps](#steps-1)
    - [Verification](#verification-1)
    - [Rollback](#rollback-1)
  - [Procedure 3: Run an investigation](#procedure-3-run-an-investigation)
    - [Steps](#steps-2)
    - [Verification](#verification-2)
    - [Rollback](#rollback-2)
  - [Procedure 4: Test the agent](#procedure-4-test-the-agent)
    - [Steps](#steps-3)
    - [Verification](#verification-3)
    - [Rollback](#rollback-3)
  - [Procedure 5: Run the transfer pilot and interpret question 10](#procedure-5-run-the-transfer-pilot-and-interpret-question-10)
    - [Steps](#steps-4)
    - [Verification](#verification-4)
    - [Rollback](#rollback-4)
- [Troubleshooting](#troubleshooting)
  - [Scenario: A subscription run is billed to the API](#scenario-a-subscription-run-is-billed-to-the-api)
    - [Steps](#steps-5)
  - [Scenario: An analysis reports a tool as unavailable](#scenario-an-analysis-reports-a-tool-as-unavailable)
    - [Steps](#steps-6)
- [Escalation](#escalation)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:last-verified:start-->
## Last Verified

| Date | PR | Commit | Verified by |
| ---- | -- | ------ | ----------- |
| 2026-12-18 |  | 7f40ffe | coding agent (offline only) |

**Notes:** Uncommitted working tree on top of 7f40ffe. Procedure 5 verified offline only. `just check` passed (297 tests),
including the scripted transfer-pilot replay in both transports and an
offline CLI run with both pilot flags enabled. No live model, network or real
case was used. The FOR577 comparison is blocked (see IMPL-0004 Results).
Procedures 2–3 with `--auth` and the live dataset step of Procedure 4 were not
re-run. The previous verification (2026-12-13, 655dc26) covered `just setup`,
the test suite, the offline demo and `linuxir spoliation-test` (10/10 blocked).

<!--docz:last-verified:end-->

<!--docz:overview:start-->
## Overview

**LinuxIR Agent** is an autonomous, multi-agent Digital Forensics and
Incident Response (DFIR) triage system. It employs strict, model-independent
guardrails to ensure evidence integrity, making it safe for live host
analysis or offline disk/pcap triage. This runbook covers how to set up, use,
test, and interact with the agent.

**Service:** `linuxir` CLI

**Owner:** Piranha

<!--docz:overview:end-->

<!--docz:when:start-->
## When to Use

- Setting up the agent on a new analysis host.
- Running an investigation against a case's evidence.
- Testing the agent, offline or against real-world datasets.

<!--docz:when:end-->

<!--docz:prerequisites:start-->
## Prerequisites

- **Python 3.12+**
- **`uv` package manager**: `curl -LsSf https://astral.sh/uv/install.sh | sh`
- **Forensic tools** (standard Linux DFIR tooling, e.g. `tshark`,
  `volatility3`): `sudo apt-get install tshark`
- For live runs, either a Claude Pro/Max subscription or an Anthropic API key.

<!--docz:prerequisites:end-->

## Procedures

<!--docz:procedure:start-->
### Procedure 1: Install

Clone the repository and install the application with `uv`.

<!--docz:steps:start-->
#### Steps

1. Clone the repository and install:

   ```bash
   git clone https://github.com/piranhap/linuxir-agent
   cd linuxir-agent
   just setup        # or: uv sync --all-extras --all-groups
   ```

<!--docz:steps:end-->

<!--docz:verification:start-->
#### Verification

- `uv run linuxir --help` prints the CLI usage.

<!--docz:verification:end-->

<!--docz:rollback:start-->
#### Rollback

1. Delete the clone (and its `.venv/`).

<!--docz:rollback:end-->
<!--docz:procedure:end-->

<!--docz:procedure:start-->
### Procedure 2: Authenticate

The agent can run using either the **billed Anthropic API** or the **Claude
Agent SDK ($0 per-token via your Claude Pro/Max subscription)**.

<!--docz:steps:start-->
#### Steps

1. **Option A — Subscription (recommended, $0 cost).** Use your Claude
   Pro/Max account to run the agent locally without API billing.
   1. Install Claude Code: `npm install -g @anthropic-ai/claude-code`
   2. Authenticate: `claude setup-token`
   3. Export the token:

      ```bash
      export CLAUDE_CODE_OAUTH_TOKEN="<token from claude setup-token>"
      ```

   Make sure `ANTHROPIC_API_KEY` is **not** set, as it will silently
   override the token.
2. **Option B — Billed API.** If you prefer standard API billing, export your
   API key:

   ```bash
   export ANTHROPIC_API_KEY="<your Anthropic API key>"
   ```

<!--docz:steps:end-->

<!--docz:verification:start-->
#### Verification

- For Option A, `echo "${ANTHROPIC_API_KEY:-unset}"` prints `unset`.

<!--docz:verification:end-->

<!--docz:rollback:start-->
#### Rollback

1. `unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY`

<!--docz:rollback:end-->
<!--docz:procedure:end-->

<!--docz:procedure:start-->
### Procedure 3: Run an investigation

Investigations are driven by **Case YAML** files. A case file defines the
evidence scope (directories containing disk images, raw logs, EML files,
PCAPs, or memory dumps).

<!--docz:steps:start-->
#### Steps

1. Write a case file, e.g. `cases/my-case.yaml`:

   ```yaml
   case_id: incident-042
   evidence_scope:
     - ../evidence/compromised_server_dump
   workspace: ../out/incident-042
   ```

2. Run the `linuxir` CLI, pointing it to your case file. The `--auth` flag
   selects the authentication method (`subscription` or `api`):

   ```bash
   uv run linuxir analyze --case cases/my-case.yaml --auth subscription
   ```

   The system orchestrates the Disk, Log, Memory, and Network specialist
   agents to analyze the evidence. When complete, an independent **Auditor
   Agent** reviews all findings, dropping any that hallucinate or
   misrepresent the cited tool output.
3. Use the **interactive QA mode** the CLI drops you into once the analysis
   completes. It loads the final `report.md` as context; ask questions about
   the case and it answers strictly from the vetted evidence in the report.
   Type `exit` or `quit` to end the session.

   ```text
   ============================================================
   Investigation complete. Entering interactive QA mode.
   Type 'exit' or 'quit' to end the session.
   ============================================================

   User > What was the MD5 hash of the payload?
   Agent > The MD5 hash of the payload (.msc file) was f436b02020fa59f3f71e0b6dcac6c7d3.

   User > Did you find the password for the ZIP?
   Agent > Yes, the password for the ZIP attachment was disclosed in the email body as: 2024qwbs8.

   User > exit

   Exiting QA mode.
   ```

<!--docz:steps:end-->

<!--docz:verification:start-->
#### Verification

- The workspace holds the structured Markdown "Obsidian vault" with the full
  investigation results:

  ```text
  out/incident-042/
  ├── audit/
  │   ├── tool-calls.jsonl            # Cryptographically traceable audit log (UUIDs)
  │   └── spoliation-attempts.jsonl   # Blocked destructive commands
  └── vault/
      ├── report.md                   # Executive summary
      ├── analysis-disk.md            # Raw disk agent findings
      ├── analysis-log.md             # Raw log agent findings
      ├── analysis-network.md         # Raw network agent findings
      ├── analysis-polished.md        # Senior IR narrative
      ├── Persona/
      │   ├── attacker-profile.md
      │   ├── narrative.md
      │   └── timeline.md
      └── Report/
          ├── compromise-answers.md   # The 12 mandatory SANS IR questions
          ├── ioc-ttp.md              # Extracted IOCs & MITRE mappings
          └── recommendations.md      # Hardening/Remediation steps
  ```

<!--docz:verification:end-->

<!--docz:rollback:start-->
#### Rollback

1. Not applicable: evidence is read-only. Delete the case's `workspace`
   directory to discard a run.

<!--docz:rollback:end-->
<!--docz:procedure:end-->

<!--docz:procedure:start-->
### Procedure 4: Test the agent

Run the test suite, the offline demo, or a real-world dataset.

<!--docz:steps:start-->
#### Steps

1. Run the test suite. It exercises the pipeline, the simulated `demo`
   responder, the spoliation guardrails, and the audit logging mechanisms:

   ```bash
   uv run pytest
   ```

2. Run the offline demo. It tests the end-to-end pipeline against bundled
   fixture evidence without spending API tokens or needing a network
   connection, using a scriptable stand-in LLM:

   ```bash
   uv run linuxir analyze --case cases/sample-case.yaml --offline
   ```

3. For live validation, download external CTF datasets (e.g. from
   [DFIR-LABS](https://github.com/Azr43lKn1ght/DFIR-LABS)) and point a case
   file at the extracted PCAPs or disk images. The `cases/phishing-case.yaml`
   template in this repository is pre-configured to analyze the "Master of
   DFIR - Phishing" challenge from DFIR-LABS if the evidence is extracted to
   the `evidence/phishing/` directory.

<!--docz:steps:end-->

<!--docz:verification:start-->
#### Verification

- `pytest` reports no failures.
- The offline demo prints its findings and the paths of the report, notes,
  audit log, and spoliation log under `out/demo-001/`.

<!--docz:verification:end-->

<!--docz:rollback:start-->
#### Rollback

1. Not applicable.

<!--docz:rollback:end-->
<!--docz:procedure:end-->

<!--docz:procedure:start-->
### Procedure 5: Run the transfer pilot and interpret question 10

Pilot for [DESIGN-0004](../design/0004-audited-transfer-assessment-and-evidence-follow-up.md)
and [ADR-0002](../adr/0002-bound-evidence-follow-up-to-one-assignment-per-case.md). Both
settings default to `false`. A default case behaves exactly as before, apart from the
corrected direction labels and the neutral network prompt.

<!--docz:steps:start-->
#### Steps

1. Add the settings to the case YAML. Flags must be YAML booleans. Authority paths are
   resolved relative to the case file and must stay inside `evidence_scope`, otherwise
   loading fails:

   ```yaml
   internal_networks: [10.42.0.0/16]   # complete internal ranges per address family
   transfer_assessment: true            # verify citations, assess each transfer
   transfer_followup: true              # also allow ONE targeted follow-up per run
   transfer_authority_sources: [./evidence/approvals.log]
   ```

   `transfer_followup: true` without `transfer_assessment: true` is rejected.
2. Run as usual (`linuxir analyze --case <case>.yaml`, any runtime). Use `--offline` or the
   replay harness (`linuxir.pilot_replay`) for rehearsal. Each CLI invocation is a new run
   with a new run ID.
3. Read `vault/Report/compromise-answers.md` question 10. On pilot runs it is rendered only
   from the audited assessment, one line per transfer:
   - **confirmed exfiltration**: outbound, completed, identified data, linked recipient
     and unauthorized disclosure established, either by an applicable denial or by
     independently recorded attacker control of the *receiving account* plus a linked
     receipt. The combined claim passed the auditor.
   - **authorized**: completed, and an approval from a designated authority source covers
     this recipient, data and account.
   - **suspicious**: attempted or failed delivery with verified unauthorized intent.
   - **inconclusive**: everything else. The `Unresolved:` lines list the missing facts.
     `Flagged for analyst review` means conflicting records or a rejected combined audit.
     Resolve these by hand.

   An external address, large volume, missing approval, unknown recipient, provider or IP
   match, or shell history alone never confirms disclosure. Local staging, inbound copies
   and internal moves stay descriptive.
4. Check the follow-up line. `Follow-up lookup: transfer T… → source S…` names the single
   assignment, and `Deferred lookup` names checks left for an analyst. `No follow-up ran: invalid`
   means the planner response was rejected as a whole and nothing was dispatched.
5. Audit trail: `audit/tool-calls.jsonl` holds every read, including inventory listings
   (`agent: inventory`) and follow-up calls (`agent: *_followup`). It also holds
   `citations_checked`, `transfer_assessed` and `transfer_pilot_done` events (call counts,
   elapsed time, citation losses by cause). `runs/<run_id>/` holds the locked checkpoint
   and the de-duplicated state events.

<!--docz:steps:end-->

<!--docz:verification:start-->
#### Verification

- `runs/<run_id>/checkpoint.json` shows `"state": "closed"`. Any other state means the run
  was interrupted. The next run reports it under `interrupted_runs` and never replays it.
- A follow-up used at most 6 model turns and 8 gateway calls (`decision: budget_exhausted`
  lines mark refused calls).
- `just test` passes, including `tests/integration/test_transfer_replay.py` (12 scripted
  scenarios × 4 variants).

<!--docz:verification:end-->

<!--docz:rollback:start-->
#### Rollback

1. Set `transfer_followup: false` to stop extra collection. Replays then show zero
   additional assignments, and the citation and audit checks keep running.
2. Also set `transfer_assessment: false` and rerun in a **fresh workspace** to restore
   legacy reporting. Keep the earlier workspace, including its `runs/` checkpoints and the
   disputed report, for comparison. Flag unverified transfer claims for human review
   before release.

<!--docz:rollback:end-->
<!--docz:procedure:end-->

## Troubleshooting

<!--docz:scenario:start-->
### Scenario: A subscription run is billed to the API

**Likely cause:** `ANTHROPIC_API_KEY` is set and silently overrides
`CLAUDE_CODE_OAUTH_TOKEN`.

<!--docz:steps:start-->
#### Steps

1. Diagnose: `echo "${ANTHROPIC_API_KEY:-unset}"`
2. Resolve: `unset ANTHROPIC_API_KEY` and rerun with `--auth subscription`.

<!--docz:steps:end-->
<!--docz:scenario:end-->

<!--docz:scenario:start-->
### Scenario: An analysis reports a tool as unavailable

**Likely cause:** the tool's binary (e.g. `tshark`, `volatility3`) is not
installed. The tool returns a structured "unavailable" result and the
affected analysis is incomplete, never fabricated.

<!--docz:steps:start-->
#### Steps

1. Diagnose: `command -v tshark vol` on the analysis host.
2. Resolve: install the missing tool (see Prerequisites) and rerun the case.

<!--docz:steps:end-->
<!--docz:scenario:end-->

<!--docz:escalation:start-->
## Escalation

| Who | When | How |
| --- | ---- | --- |
|     |      |     |

<!--docz:escalation:end-->

<!--docz:references:start-->
## References

- [DESIGN-0002](../design/0002-evidence-dataset.md) — evidence datasets
- [INV-0001](../investigation/0001-accuracy-report.md) — accuracy & integrity report

<!--docz:references:end-->
