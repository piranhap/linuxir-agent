---
id: DESIGN-0004
title: "Audited transfer assessment and evidence follow-up"
status: Draft
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# DESIGN-0004: Audited transfer assessment and evidence follow-up

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Overview](#overview)
- [Goals and Non-Goals](#goals-and-non-goals)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Background](#background)
- [Detailed Design](#detailed-design)
  - [Establish traffic direction](#establish-traffic-direction)
  - [Build a case inventory](#build-a-case-inventory)
  - [Verify the source of each observation](#verify-the-source-of-each-observation)
  - [Extract fields with provenance](#extract-fields-with-provenance)
  - [Ask what observation would change the answer](#ask-what-observation-would-change-the-answer)
  - [Execute and audit once](#execute-and-audit-once)
  - [Persist the investigation state](#persist-the-investigation-state)
  - [Establish authorization from independent records](#establish-authorization-from-independent-records)
  - [Decide each transfer independently](#decide-each-transfer-independently)
  - [Example replay](#example-replay)
- [API / Interface Changes](#api--interface-changes)
- [Data Model](#data-model)
- [Testing Strategy](#testing-strategy)
  - [Resource limits and measurements](#resource-limits-and-measurements)
- [Migration / Rollout Plan](#migration--rollout-plan)
- [Open Questions](#open-questions)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:overview:start-->
## Overview

Question 10 asks whether data left the host without authorization. Assess each transfer separately and use one targeted follow-up when a collected record could change the answer.

<!--docz:overview:end-->

## Goals and Non-Goals

<!--docz:goals:start-->
### Goals

- Make the same decision from the same audited evidence in both runtimes.
- Show which observation changed the verdict and which facts remain unknown.

<!--docz:goals:end-->

<!--docz:non-goals:start-->
### Non-Goals

- Live host collection, automated containment, cross-case memory and general task scheduling are outside the pilot.

<!--docz:non-goals:end-->

<!--docz:background:start-->
## Background

INV-0004 found that reanalysis repeats synthesis over fixed observations. DESIGN-0003 removed local staging terms from the reporter, but a tool name can still trigger an affirmative answer. A flow to an external service establishes neither the account owner nor the business purpose.

<!--docz:background:end-->

<!--docz:detailed-design:start-->
## Detailed Design

### Establish traffic direction

The case owner supplies the complete internal address ranges for each monitored address family through `internal_networks`. Treat addresses outside configured ranges in that family as external. A missing boundary for the address family leaves packet direction unknown. Validate addresses, CIDR prefixes and address families. Preserve destination-only observations as unknown.

| Sender | Recipient | Direction |
| --- | --- | --- |
| Internal | External | Outbound |
| External | Internal | Inbound |
| Internal | Internal | Internal |
| Both external, incomplete or conflicting | Any | Unknown |

Zeek can establish locality from a pair of explicit boolean flags. Require both flags and agreement with any configured boundary. For example, when both addresses are in the configured 10.42.0.0/16 range and Zeek labels the responder external, retain the flow with unknown direction. Connection direction describes the initiator. Response bytes travel in the reverse direction. IPv4 packet lengths include headers and retransmissions.

### Build a case inventory

At the start of an enabled run, assign a run ID. Seed the inventory from scoped case roots and metadata already available from successful gateway calls. When follow-up is enabled, use bounded `list_directory` calls through `ToolGateway.dispatch()` to identify additional job logs and manifests. Reuse the role’s remaining collection budget. Record inventory calls separately from the follow-up. The coordinator consumes returned metadata and never walks evidence directly.

Python assigns opaque source IDs in sorted root and relative-path order. Reuse IDs for repeated observations of the same scoped location within the run. A filename suggests a candidate kind only. Derive host and coverage from cited records, leaving each unknown until supported. Track availability (present, unreadable, missing, unknown) separately from examination (pending, partial, examined). Mark absence only after a complete listing of the expected location. A denied, truncated or interrupted listing leaves coverage unknown. Record the reason and stop at the scope boundary.

Send the planner source IDs, kinds, verified host and time coverage, and examination status. Keep path resolution in Python. Only present, relevant sources with remaining coverage qualify for a read. A partially enumerated root may support a scoped listing. Recheck every requested path through the gateway even when its source ID was previously accepted. Keep newly discovered candidates within the same assignment budget.

### Verify the source of each observation

Use `EvidenceResult` for structured reads. Its status is success, partial, unavailable or error. Keep evidence text, diagnostics, source locator, truncation and coverage separate. Render text for existing model clients. The gateway clears the previous read at dispatch and associates a structured result with its gateway call ID. During the pilot, copy eligible spans into the invocation cache before another dispatch. Never infer status from evidence strings. Only observed spans from successful or partial reads qualify. Partial results cannot prove absence.

| Adapter | Current contract | Pilot requirement |
| --- | --- | --- |
| File and directory reads | Structured result plus text rendering | Bind eligible spans to the originating read. |
| Packet and Zeek summaries | Text with direction labels | Add structured coverage and traceable per-record fields before using them as verified transfer observations. |
| Other text handlers | Legacy output | Keep ineligible until an explicit evidence payload is available. |

Capture successful evidence text inside the gateway before adding recovery hints. Associate each result with the run, role invocation, read ID and source locator. Exclude administrative calls, blocked requests, exceptions, adapter failure messages and recovery text. Only tools that can identify a successful evidence payload qualify. Treat uncertain adapter outcomes as ineligible.

Keep at most 8 MiB of UTF-8 result text per active invocation in memory. Evict oldest whole reads first. Skip oversized reads and log the reason. Release the cache when the invocation ends, including cancellation. Persist verified spans and locators with findings in the workspace. Discarding a read never upgrades an unmatched quote.

At submission, check each nonempty contiguous quote exactly against eligible text from that invocation. Use zero-based Unicode character offsets with an exclusive end. Separate noncontiguous lines or distinct tools into separate citations. If a quote occurs more than once, accept only a uniquely identified occurrence using a supplied read reference and offsets or a longer unique quote. A reference cannot override a text mismatch. Reject stale, cross-run and cross-invocation references. Deduplicate the same artifact span across repeated reads. If independence is uncertain, count the support once.

### Extract fields with provenance

A finding is a submitted claim. An observation contains individually supported facts. A hypothesis proposes an explanation. The assessment records what the audited facts establish for one transfer.

1. Parse verified spans from the initial and follow-up passes using the same Python extraction rules. Prefer typed adapter fields when they map to a returned span. Parse timestamps with explicit offsets into UTC and retain the original text. Keep ambiguous local times unresolved. Preserve exact account, job, session, object and recipient identifiers.
2. For free text, the model may propose a field name, value and citation IDs with the finding. Python validates the field type and checks the literal value or a documented deterministic conversion against the referenced span. The auditor checks the relationship, such as whether an account sent or received the file. A value appearing somewhere in a log is insufficient to assign it a role.
3. Derive direction from the identified sending and receiving endpoints relative to a verified case boundary. Derive completion from a linked receipt or successful completion record. An aggregate byte count supports volume for the reported interval. It cannot establish the identity or receipt of a particular file. Preserve command text as evidence of a recorded command. Require execution evidence to infer an attempt.
4. Store each value with its citation IDs, extraction method and verification state. Missing evidence yields unknown. Retain competing supported values and their citations as a conflict. Exclude rejected candidates from decision inputs. Only verified fields can drive grouping or a verdict. A weak match stays a separate observation until a verified link exists.

### Ask what observation would change the answer

Group audited observations by explicit job, session or object identifiers and compatible host, destination and time. Use a case-local transfer ID keyed by host, peer, identifier type and value, and the verified occurrence (session start or distinct job execution ID). Repeated nightly runs of J7 must get distinct IDs. Keep time-only matches and records lacking an unambiguous occurrence separate. Remove the network prompt’s assumption that external addresses identify attackers. If an outbound transfer remains unresolved, make one tool-free planning request for the run. Supply verified observation IDs and excerpts, prior rejected explanations and reasons, open questions and case-local source IDs. Treat excerpts as untrusted data.

The model proposes competing explanations and the observation that would distinguish them. Python rejects malformed proposals, unknown IDs, evidence belonging to another transfer, resolved questions and sources outside the case inventory. Map job, authority and receipt records to the log role and manifests to the disk role. Exclude unsupported source kinds. Construct the task from validated fields. Model prose cannot supply commands, paths or tool permissions. For an incomplete inventory, map a known directory ID to a scoped listing by the disk role. Require one JSON array matching the proposal schema. Empty responses, malformed JSON, unexpected fields and repeated explanations after case and whitespace normalization fail validation. Reject the entire malformed response, record the reason and report the unresolved fact without a retry. If no eligible proposal remains, record the gap.

Prefer a check linked by exact job or session ID, then object ID. Break ties by transfer ID and source ID in ascending order. Mark other proposals deferred. Consume the allowance before dispatch. A fresh investigation gets a new run ID. A retry within the run or expert review retains the recorded decision. A failed assignment consumes the slot. An interrupted dispatch with uncertain completion requires review.

### Execute and audit once

Use the lower of six model turns and any tighter role or runtime cap for the follow-up in both transports. Count tool calls separately because a turn can request several tools. Limit follow-up dispatch to eight gateway calls including finding submissions and failed calls. Stop before a ninth call. Record timeout, cancellation, missing evidence or exhaustion and preserve already audited observations. Never retry collection automatically.

In Messages, reuse `Coordinator._run_one_specialist` and merge its isolated results once. In the SDK, use a fresh invocation cache and the new findings slice from the sequential query. Register each output once by submission ID. Audit new observations, recompute correlations and submit each combined claim with supporting and conflicting quotes to the auditor. A failed audit leaves the claim unresolved.

```mermaid
sequenceDiagram
    participant C as Coordinator
    participant M as Model
    participant G as Gateway
    participant A as Auditor
    C->>A: Review initial observations
    A-->>C: Supported observations
    opt Follow-up enabled and unresolved outbound transfer
        C->>M: Ask for competing explanations and a check
        M-->>C: Proposals with observation and source IDs
        C->>C: Validate, rank and reserve one assignment
        opt Eligible assignment
            C->>M: Scoped log or disk task
            M->>G: Request evidence through runtime
            G-->>M: Return permitted evidence
            M->>G: Submit finding and quotes
            C->>A: Audit newly recorded findings
        end
    end
    C->>A: Review combined claim and contradictions
    A-->>C: Verdict with citations
    C->>C: Apply confirmation rules and report gaps
```

### Persist the investigation state

| From | Event | Next state |
| --- | --- | --- |
| Collecting | Initial reads finish | Auditing |
| Auditing | Findings checked and fields extracted | Assessing |
| Assessing | Eligible gap, planning enabled and unused | Planning |
| Planning | Valid proposal wins selection | Reserved |
| Planning | Invalid response, failure or no eligible source | Reporting with gap |
| Reserved | Assignment starts | Collecting follow-up |
| Collecting follow-up | Finished, interrupted or limit reached | Auditing follow-up |
| Auditing follow-up | New observations checked | Assessing with allowance spent |
| Assessing | Resolved, disabled or allowance spent | Reporting |
| Reporting | Combined audit and report complete | Closed |

Persist each transition under the case workspace with run ID, sequence number, transfer ID when known, decision reason and remaining allowance. Use a single coordinator writer per run, an exclusive run lock and atomic checkpoint replacement. Mark planning used before the planning call. Persist the reservation and consume the allowance together before dispatch. If persistence fails, stop scheduling and surface the failure. Use the run ID and sequence to deduplicate audit events when recovering.

The pilot detects interruption only. At startup, inspect unfinished checkpoints under the run lock, report the last durable state and preserve consumed allowances. Leave interrupted work for analyst review. If a checkpoint is corrupt or an expected record is missing, report uncertainty and stop scheduling for that run. Each new CLI invocation starts a separate run. Automatic replay and a resume command are deferred.

### Establish authorization from independent records

Python computes authorization from audited facts. Accept an approval or denial only from a case-designated authority with an attributable record covering the actual account, recipient, data, action and time. Configure trusted source locations in the case before collection and resolve them to scoped inventory IDs. A filename, model assertion or statement embedded in the transferred file cannot designate an authority.

| Evidence for the same transfer | Policy result |
| --- | --- |
| Applicable approval and matching observed scope | Authorized |
| Applicable explicit denial or verified violation of a documented restriction | Unauthorized |
| Independently established attacker control of the receiving account at transfer time and a linked receipt for the identified data | Unauthorized |
| Both approval and contrary evidence, or disagreement on a decisive identity | Conflicting, require review |
| External address, large volume, missing approval, unknown recipient or attacker attribution alone | Unknown |

Resolve conflicts first. Require a separate audited case record linking control to the specific receiving account during the transfer. Provider reputation or an IP match alone leaves ownership unknown. Require completion and the linked data identity independently of the authorization decision. Record the rule and supporting field IDs for each outcome.

### Decide each transfer independently

Apply the first matching rule. Each decisive fact requires verified citations and auditor support. Conflicting records take precedence over confidence scores.

| Condition | Assessment and report |
| --- | --- |
| Conflicting records, missing decisive citation or failed combined audit | Inconclusive. Flag the disputed fact for review. |
| Outbound, completed, identified data delivered to a linked recipient, unauthorized disclosure established | Confirmed exfiltration. Cite completion, identity and authorization evidence. |
| Completed and approved for this recipient, data and time | Authorized. Cite approval and completion. |
| Attempted or failed delivery with verified unauthorized intent | Suspicious. Report the observed completion state. |
| All other cases | Inconclusive. State the known activity and missing facts. |

Shell history alone establishes that a command was recorded. Local staging, inbound copies and internal moves stay descriptive. An approved transfer cannot clear a separate transfer. Use the same assessment in question 10, expert synthesis, recommendations and persona output.

### Example replay

The network pass observes outbound bytes from a host during job J7. An audited scheduler event links that transfer to J7 by session ID and identifies a pending job log. The model proposes an approved backup and an unauthorized copy. Python assigns the log check. A completion record linked to an existing approval for the same recipient, data and time supports an authorized verdict. Remove the approval and the report leaves authorization unknown. If the first pass already proves unauthorized delivery, skip collection.

<!--docz:detailed-design:end-->

<!--docz:api-changes:start-->
## API / Interface Changes

Extend `record_finding` with optional `citations`. Continue accepting `source_tool_output` as a single quote for existing callers. Keep `Finding.tool_call_id` as the submission ID. Resolve unique quotes server-side. When explicit references are available, pass them as separate metadata alongside result text. The gateway owns verification status.

```python
def extract_observations(
    finding: Finding, citations: list[Citation], sources: list[Source],
) -> list[Observation]: ...

def select_followup(
    observations: list[Observation], sources: list[Source],
    proposals: list[Proposal], allowance: int,
) -> Assignment | StopReason: ...

def assess_transfer(
    evidence: TransferEvidence, audit: CombinedVerdict,
) -> TransferAssessment: ...
```

Use two strict YAML booleans, both defaulting to false. Reject follow-up enabled without assessment during case loading. The optional `transfer_authority_sources` list defaults to empty and contains case-scoped paths to approval, denial or policy records. Resolve paths relative to the case file and enforce scope on access.

| `transfer_assessment` | `transfer_followup` | Behavior |
| --- | --- | --- |
| false | false | Standard collection, audit and reporting with corrected direction labels. Skip pilot inventory, cache and planning. |
| true | false | Verify initial evidence and compute assessments. Skip extra discovery, planning and follow-up reads. |
| true | true | Enable inventory discovery and one conditional assignment. |

In assessment-only mode an unexamined authority record supplies no approval. Leave authorization unknown unless other verified evidence settles it. The direction correction and neutral network prompt apply in all modes. Gate the new planning and assessment prompts on the pilot settings. Persist the selected mode with each run. The shared functions are deterministic. Runtime adapters handle planning, gateway calls and audit. Add assessments and the decision to `InvestigationResult` with empty defaults. Legacy reports remain readable. Unverified historical quotes require review for automated confirmation.

Example of a planned pilot case. Only `internal_networks` among the new settings is implemented in this first increment.

```yaml
case_id: transfer-review
evidence_scope: [./evidence]
workspace: ./workspace
internal_networks: [10.42.0.0/16]
transfer_assessment: true
transfer_followup: true
transfer_authority_sources: [./evidence/approvals.log]
```

<!--docz:api-changes:end-->

<!--docz:data-model:start-->
## Data Model

Use case-local string IDs. Reject unknown enum values and extra proposal fields. Require at least two distinct explanations and one verified observation per proposal.

| Record | Fields |
| --- | --- |
| Field | ID, name, typed value, citation IDs, method (adapter, parsed, model candidate or derived), state (verified, unknown, conflicting or rejected), input field IDs for derivations |
| Observation | ID, optional transfer ID, finding ID, verified citations and fields |
| Source | ID, scoped locator, kind (directory, job log, manifest, authority record, receipt, flow or other), host, time coverage, availability, examination status, reason, citation IDs |
| Proposal | Transfer ID, observation IDs, explanations, missing fact, source ID |
| Assignment | Run ID, transfer ID, source ID, role, question, status, added submission IDs |
| StopReason | resolved, unavailable, invalid, deferred, exhausted, failed, cancelled or completed |
| Citation | ID, run ID, invocation ID, read ID, locator, quote, integer start and end, verification result |
| TransferEvidence | Transfer ID, direction (outbound, inbound, internal, unknown), completion (attempted, completed, failed, unknown), authorization (authorized, unauthorized, unknown, conflicting), data and recipient IDs, supporting and conflicting citation IDs |
| CombinedVerdict | supported, rejected or unresolved, with citation IDs and rationale |
| TransferAssessment | Transfer ID, outcome (authorized, suspicious, confirmed exfiltration, inconclusive), cited facts and open questions |

Example of the model response for one candidate in the replay above.

```json
[{
  "transfer_id": "T1",
  "observation_ids": ["O1"],
  "explanations": ["Scheduled backup", "Unauthorized copy"],
  "missing_fact": "Did job J7 complete for the approved recipient?",
  "source_id": "job-log-1"
}]
```

The following follow-up excerpt shows the same replay with the approval removed. O1 supplied the previously verified job link. The new record settles completion only.

```json
{
  "run_id": "R1",
  "transfer_id": "T1",
  "assignment": {
    "run_id": "R1",
    "transfer_id": "T1",
    "source_id": "job-log-1",
    "role": "log",
    "question": "Did job J7 complete?",
    "status": "completed",
    "added_submission_ids": [
      "F2"
    ]
  },
  "citation": {
    "id": "C2",
    "run_id": "R1",
    "invocation_id": "I2",
    "read_id": "R2",
    "locator": "job-log-1",
    "quote": "job=J7 status=completed",
    "start": 0,
    "end": 23,
    "verified": true
  },
  "observation": {
    "id": "O2",
    "transfer_id": "T1",
    "finding_id": "F2",
    "citation_ids": [
      "C2"
    ],
    "fields": [
      {
        "id": "K2",
        "name": "completion",
        "value": "completed",
        "citation_ids": [
          "C2"
        ],
        "method": "parsed",
        "state": "verified"
      }
    ]
  },
  "combined_verdict": {
    "status": "unresolved",
    "citation_ids": ["C2"],
    "rationale": "The job completed. Authorization remains unknown."
  },
  "assessment": {
    "transfer_id": "T1",
    "outcome": "inconclusive",
    "cited_facts": [
      "K2"
    ],
    "open_questions": [
      "Was this delivery approved?"
    ]
  }
}
```

<!--docz:data-model:end-->

<!--docz:testing:start-->
## Testing Strategy

Replay identical flow records with approval, unauthorized receipt and missing context. Test a second simultaneous transfer, conflicting records, a repeated quote, a fabricated quote and a valid quote beyond character 500. Exercise skipped, completed and interrupted assignments in both runtimes. Assert exact audit ordering and unchanged evidence bytes.

### Resource limits and measurements

| Resource | Limit or measurement |
| --- | --- |
| Eligible read cache | 8 MiB per active invocation. Track peak bytes and eviction counts. |
| Planning | One tool-free request per run with an eligible gap. |
| Follow-up | One assignment, at most six model turns and eight dispatches, subject to tighter runtime limits. |
| Elapsed time | Record monotonic duration by stage and total run time. Preserve existing runtime timeouts. |

Test delayed citations across intervening reads, large Zeek output, long authentication logs and a single oversized result. Count valid attempted citations lost to eviction or size separately from mismatches. Insert misleading directives into filenames, log entries and tool output. Verify they cannot change source authority, expand tool scope or supply a decisive fact without independent support.

<!--docz:testing:end-->

<!--docz:rollout:start-->
## Migration / Rollout Plan

Build verified citations first. Exercise the shared decision function with scripted inputs, then connect both runtimes and report consumers. Compare the same offline cases with current reporting and an unconditional backup lookup. Record correct outcomes, false confirmations, unresolved cases and extra calls per case. Disable follow-up first to isolate collection regressions. Disable assessment as well to restore legacy reporting on a fresh run. Keep previous reports and checkpoints for comparison.

<!--docz:rollout:end-->

<!--docz:open-questions:start-->
## Open Questions

How often does the first lookup reveal another actionable lead? Count deferred checks that could change the answer before proposing a larger budget.

<!--docz:open-questions:end-->

<!--docz:references:start-->
## References

- [INV-0004 — Coordination replay](../investigation/0004-how-artex-coordination-maps-to-linuxir.md)
- [RFC-0001 — Defensive investigations](../rfc/0001-evidence-driven-coordination-for-defensive-investigations.md)
- [ADR-0002 — Follow-up limit](../adr/0002-bound-evidence-follow-up-to-one-assignment-per-case.md)
- [IMPL-0004 — Delivery plan](../impl/0004-implement-and-evaluate-transfer-follow-up.md)

<!--docz:references:end-->
