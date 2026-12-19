---
id: RFC-0001
title: "Evidence-driven coordination for defensive investigations"
status: Proposed
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# RFC-0001: Evidence-driven coordination for defensive investigations

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Summary](#summary)
- [Problem Statement](#problem-statement)
  - [Supporting Data](#supporting-data)
- [Proposed Solution](#proposed-solution)
  - [Rollout and rollback](#rollout-and-rollback)
- [Alternatives Considered](#alternatives-considered)
  - [Revise the specialist prompt](#revise-the-specialist-prompt)
  - [Use a fixed checklist](#use-a-fixed-checklist)
- [Risks and Mitigations](#risks-and-mitigations)
- [Success Criteria](#success-criteria)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:summary:start-->
## Summary

Let a result from one LinuxIR pass determine the next evidence lookup. A single model can perform both passes with different prompts and scoped tools. The pilot asks whether a particular outbound transfer was authorized.

<!--docz:summary:end-->

<!--docz:problem:start-->
## Problem Statement

A specialist can establish a fact that answers only part of an incident question. An outbound flow proves direction and volume. The recipient’s identity, the files delivered and the authority for that delivery can each require a different source.

### Supporting Data

In the FOR577 evaluation, four of five confirmed findings matched ground truth. The fifth labeled an external transfer as exfiltration, likely from the scenario’s backup-verification activity. The report also missed early web activity. Both outcomes motivate follow-up across evidence sources. [INV-0002](../investigation/0002-for577-ground-truth.md)

<!--docz:problem:end-->

<!--docz:proposal:start-->
## Proposed Solution

Build a case inventory from scoped gateway results and trace each observed field to its source. After initial audit, ask the model which competing explanations fit an unresolved transfer and what collected record could distinguish them. A scheduled backup and an unauthorized copy may produce identical flows. The model might request a job completion record in one case and a file manifest in another.

Python validates the proposed check against verified observations, available sources and the run budget. Both runtimes may execute one additional assignment per case run through the existing read-only gateway. The auditor reviews the resulting evidence and the combined claim. Python applies the same confirmation rules to every report. An applicable denial or independently established attacker control linked to receipt can support unauthorized disclosure. Missing approval alone leaves authorization unknown. Conflicts require human review.

### Rollout and rollback

Both pilot settings default to false. First verify evidence citations, then replay the planner offline in both transports, then compare reports against current behavior and a fixed backup lookup. Enable the pilot for routine runs only after the IMPL-0004 checks pass. Disable follow-up to stop additional collection. Disable assessment as well to restore prior reporting on a fresh run. Preserve the original audit trail. IMPL-0004 describes recovery for each phase.

Require the FOR577 ground-truth milestone in IMPL-0004 before expanding autonomy. Consider additional rounds only if replays show that a second available record would resolve deferred questions. Any expansion needs explicit cost limits, duplicate detection and a new decision on stopping conditions.

<!--docz:proposal:end-->

<!--docz:alternatives:start-->
## Alternatives Considered

### Revise the specialist prompt

Revising the network prompt would remove the assumption that an external address belongs to an attacker. It would still leave the reporter free to infer theft from a keyword.

### Use a fixed checklist

A fixed backup checklist would be simpler to test and provides a useful pilot baseline. Conditional follow-up also accommodates cases where the decisive record is a receiver log or a file manifest.

<!--docz:alternatives:end-->

<!--docz:risks:start-->
## Risks and Mitigations

| Risk | Impact | Likelihood | Mitigation |
| --- | --- | --- | --- |
| Specialists repeat one source as independent corroboration | Inflated confidence | Plausible | Deduplicate citations by originating read and evidence location. |
| A busy host produces coincident events | Incorrect attribution | Plausible | Record the identifiers linking events and qualify time-only matches. |
| A follow-up exhausts the available turns | Incomplete report | Plausible | Allow one assignment and report the gap at the limit. |

<!--docz:risks:end-->

<!--docz:criteria:start-->
## Success Criteria

- In both runtimes, demonstrate that a run with eligible proposals triggers one scoped assignment and a fully resolved run triggers zero. Audit the new observations before rendering the answer.
- Reject a fabricated quote and a reference from a different case. Verify a real quote beyond the audit excerpt.
- Run three offline cases with identical flow evidence. A matching approved backup record supports a backup finding. Proof of delivery to an attacker-controlled recipient supports exfiltration. With flow evidence alone, authorization remains unresolved.
- In an archive-only case and an inbound-copy case, question 10 reports only the activity supported by the evidence.
- Trace each decisive assertion to verbatim gateway output. A budget-limited replay terminates and reports its unresolved question.
- Both supported runtimes pass the existing read-only and spoliation checks. Decide whether to extend the workflow to web-tier investigations after comparing the pilot with the current reporter on the same cases.

<!--docz:criteria:end-->

<!--docz:references:start-->
## References

- [INV-0004](../investigation/0004-how-artex-coordination-maps-to-linuxir.md)
- [CERT-EU on ARTEX](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex)
- [FOR577 ground-truth comparison](../investigation/0002-for577-ground-truth.md)
- [Local staging and exfiltration in reports](../design/0003-distinguish-local-staging-from-exfiltration-in-reports.md)

- [ADR-0002 — Follow-up limit](../adr/0002-bound-evidence-follow-up-to-one-assignment-per-case.md)
- [DESIGN-0004 — Transfer assessment](../design/0004-audited-transfer-assessment-and-evidence-follow-up.md)
- [IMPL-0004 — Delivery plan](../impl/0004-implement-and-evaluate-transfer-follow-up.md)

<!--docz:references:end-->
