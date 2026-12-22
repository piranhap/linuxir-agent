---
id: ADR-0002
title: "Bound evidence follow-up to one assignment per case run"
status: Proposed
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# ADR-0002: Bound evidence follow-up to one assignment per case run

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Summary](#summary)
- [Context](#context)
- [Decision](#decision)
  - [Supporting Data](#supporting-data)
- [Consequences](#consequences)
  - [Positive](#positive)
  - [Negative](#negative)
  - [Neutral](#neutral)
- [Alternatives Considered](#alternatives-considered)
  - [Give the model sole control of follow-up](#give-the-model-sole-control-of-follow-up)
  - [Always check for backups](#always-check-for-backups)
  - [Schedule a new task after every observation](#schedule-a-new-task-after-every-observation)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:summary:start-->
## Summary

After the initial audit, let one unanswered transfer question trigger one scoped evidence collection assignment. Both runtimes use the same decision rule and require a verified source for each decisive claim.

<!--docz:summary:end-->

<!--docz:context:start-->
## Context

A confirmed observation of outbound bytes can support several explanations. A backup job record can change the assessment, but LinuxIR currently schedules collection before the first audit. The pilot needs a way to act on a specific gap while keeping case cost predictable.

<!--docz:context:end-->

<!--docz:decision:start-->
## Decision

Use a tool-free model pass to propose competing explanations and a discriminating observation after initial audit. Python validates the proposal against the case inventory, verified observations, permitted roles and run budget. It selects at most one assignment per case run and records the reason for selection or rejection. Both transports execute the chosen task through the existing gateway.

The gateway supplies the source inventory and citation links. Python verifies individual field values, and the auditor checks their meaning and the combined claim. Python enforces the evidence requirements in DESIGN-0004 before the report can confirm disclosure. Enable the pilot explicitly. Assessment can run independently of follow-up. Persist the reservation before dispatch. A new investigation starts a fresh run. Retries and expert review within that run share the original limit.

### Supporting Data

INV-0004 recorded eleven gateway calls during initial collection and zero during reanalysis. All six finding call IDs identified submissions. A separate link to the originating read lets the coordinator distinguish verified observations from unsupported suggestions.

<!--docz:decision:end-->

<!--docz:consequences:start-->
## Consequences

The limit applies across all roles and review iterations in a run.

<!--docz:positive:start-->
### Positive

- A single configured model can pursue a lead across roles. A fixed limit makes extra work measurable in offline tests.

<!--docz:positive:end-->

<!--docz:negative:start-->
### Negative

- A case with several ambiguous transfers may leave leads for an analyst. The report must identify which transfer received the lookup and which questions remain open.

<!--docz:negative:end-->

<!--docz:neutral:start-->
### Neutral

- The case workspace holds the decision history. Existing role prompts and tool scopes determine what each pass can inspect.

<!--docz:neutral:end-->
<!--docz:consequences:end-->

<!--docz:alternatives:start-->
## Alternatives Considered

### Give the model sole control of follow-up

The model could generate and execute a check in one conversation. That couples a plausible explanation to tool selection and makes limits harder to enforce consistently across transports. A separate validation step costs one planning call and can reject a useful but malformed proposal.

### Always check for backups

A fixed lookup is a simple evaluation baseline. It spends turns even when the initial findings settle the question and misses other sources such as file manifests.

### Schedule a new task after every observation

A general queue could pursue several leads. It also requires retry, deduplication and recovery policies. Revisit it if replay results show frequent unresolved cases with a second actionable lead.

<!--docz:alternatives:end-->

<!--docz:references:start-->
## References

- [INV-0004 — Coordination replay](../investigation/0004-how-artex-coordination-maps-to-linuxir.md)
- [RFC-0001 — Defensive investigations](../rfc/0001-evidence-driven-coordination-for-defensive-investigations.md)
- [DESIGN-0004 — Transfer assessment](../design/0004-audited-transfer-assessment-and-evidence-follow-up.md)
- [IMPL-0004 — Delivery plan](../impl/0004-implement-and-evaluate-transfer-follow-up.md)

<!--docz:references:end-->
