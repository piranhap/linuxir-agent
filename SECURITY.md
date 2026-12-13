# Security Policy

`linuxir` is a read-only Linux DFIR triage library and CLI. Its core promise
is that it never changes the evidence it examines. A flaw that breaks that
promise is a security issue, not just a bug.

## Supported versions

The project is pre-1.0. Only the latest released `0.x` version, and `main`,
receive security fixes.

| Version         | Supported |
| --------------- | --------- |
| latest `0.x`    | Yes       |
| older `0.x`     | No        |
| `main`          | Yes       |

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a security
problem.**

Report it privately through GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.

Direct link:
<https://github.com/piranhap/linuxir-agent/security/advisories/new>

Please include:

- the affected version or commit;
- what an attacker controls (CLI flags, case YAML, evidence content, web
  intake request, model output);
- steps or a minimal synthetic case that reproduces it;
- the impact you expect (evidence modified, guardrail bypassed, data
  disclosed, and so on).

Use synthetic evidence only. Do not send real case data or credentials.

## What to expect

These are targets for a volunteer-maintained project, not contractual
guarantees.

| Step                                | Target                    |
| ----------------------------------- | ------------------------- |
| Acknowledge the report              | within 3 business days    |
| Initial assessment and severity     | within 10 business days   |
| Fix for high or critical severity   | within 30 days of triage  |
| Fix for medium or low severity      | next planned release      |

We will keep you updated in the private advisory, agree a disclosure date
with you, and credit you in the published advisory unless you ask us not to.

## Scope

### In scope

- **Read-only bypass (high or critical).** Any path by which a tool call
  reaches a handler without going through `ToolGateway.dispatch()`
  (`src/linuxir/gateway.py`), or passes `ConstraintEnforcer.check`
  (`src/linuxir/guardrails/constraints.py`) while still being able to write,
  delete, rename, change permissions or timestamps on, or otherwise mutate
  evidence or the host under examination.
- **Evidence mutation** by any component, including adapters, the report
  writer, the case store, or the web GUI.
- **Prompt injection from evidence.** Content inside evidence (log lines,
  file names, shell history, memory strings, network payloads, threat-intel
  notes) that causes an agent to call tools it should not, call them with
  attacker-chosen arguments that escape the guardrails, exfiltrate data, or
  suppress or forge findings.
- **Audit trail tampering.** Ways to make a tool call that is not recorded,
  or to alter the recorded audit log of a run.
- **Web GUI** (`src/linuxir/web/`): authentication or authorization flaws,
  path traversal, request forgery, or code execution through the intake
  server.
- Command injection, path traversal, or unsafe deserialization in the CLI,
  case YAML loading, or adapters.
- Leaks of API keys or other secrets through logs, reports, or outputs.

### Out of scope

- Findings that are wrong or missing without any attacker influence. Those
  are accuracy bugs: open a normal issue with the `accuracy` label.
- Running `linuxir` with privileges or on mounts you have deliberately made
  writable, when the tool itself issues no write.
- Exposing the web GUI beyond `127.0.0.1` without your own authentication
  and TLS in front of it.
- Vulnerabilities in third-party dependencies with no demonstrated impact on
  `linuxir` (report those upstream; Dependabot tracks them here).
- Model output quality, hallucinated findings, or cost, unless caused by
  injected evidence content as described above.
- Fake keys, IPs, and indicators in `tests/fixtures/` and `out/`: these are
  synthetic attack artifacts.
- Social engineering, denial of service by resource exhaustion on your own
  machine, and issues requiring a compromised host or account.
