---
id: IMPL-0004
title: "Implement and evaluate transfer follow-up"
status: Completed
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD024 MD025 MD041 -->

# IMPL-0004: Implement and evaluate transfer follow-up

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Objective](#objective)
- [Scope](#scope)
  - [In Scope](#in-scope)
  - [Out of Scope](#out-of-scope)
- [Implementation Phases](#implementation-phases)
  - [Phase 1: Build the inventory and verify observations](#phase-1-build-the-inventory-and-verify-observations)
    - [Tasks](#tasks)
    - [Success Criteria](#success-criteria)
  - [Phase 2: Run one targeted follow-up](#phase-2-run-one-targeted-follow-up)
    - [Tasks](#tasks-1)
    - [Success Criteria](#success-criteria-1)
  - [Phase 3: Validate reports and measure outcomes](#phase-3-validate-reports-and-measure-outcomes)
    - [Tasks](#tasks-2)
    - [Success Criteria](#success-criteria-2)
- [Results](#results)
  - [Phase 1 evidence](#phase-1-evidence)
  - [Phase 2 evidence](#phase-2-evidence)
  - [Phase 3 evidence and pilot evaluation](#phase-3-evidence-and-pilot-evaluation)
  - [FOR577 ground-truth milestone: blocked, expansion on hold](#for577-ground-truth-milestone-blocked-expansion-on-hold)
  - [Repository checks](#repository-checks)
- [File Changes](#file-changes)
- [Testing Plan](#testing-plan)
  - [Pilot evaluation](#pilot-evaluation)
  - [Ground-truth milestone before wider autonomy](#ground-truth-milestone-before-wider-autonomy)
- [Dependencies](#dependencies)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:objective:start-->
## Objective

**Implements:** [DESIGN-0004](../design/0004-audited-transfer-assessment-and-evidence-follow-up.md). Deliver a reproducible case where a verified observation changes the next read and the final answer.

<!--docz:objective:end-->

<!--docz:scope:start-->
## Scope

<!--docz:in-scope:start-->
### In Scope

- Source verification, one follow-up, audit, reporting and offline parity across both runtimes.

<!--docz:in-scope:end-->

<!--docz:out-of-scope:start-->
### Out of Scope

- Additional assignment rounds, global storage and live network collection.

<!--docz:out-of-scope:end-->
<!--docz:scope:end-->

## Implementation Phases

Each phase builds on the previous one. A phase is complete when all its tasks
are checked off and its success criteria are met.

---

<!--docz:phase:start-->
### Phase 1: Build the inventory and verify observations

**Rollback** — Disable both pilot settings. If reverting the producer, keep the optional-field reader. Retain previously recorded citations and audit logs. Verify a legacy case can be reopened.

<!--docz:tasks:start-->
#### Tasks

- [x] Read optional CIDRs from case YAML. Classify IPv4 packets by both endpoints and reject incomplete or contradictory Zeek locality. Test both through the gateway.
- [x] Separate file and directory evidence from diagnostics in structured results. Preserve text rendering and verify blocked reads clear prior metadata.
- [x] Add structured coverage and per-record provenance for packet and Zeek results before admitting them as verified observations.
- [x] Capture current question 10 output for identical flows with approved, unauthorized and missing recipient context. Build synthetic records under `tmp_path`.
- [x] Add strict case settings for assessment, follow-up and trusted authority paths. Test defaults, invalid combinations, path scope and both runtime entry points.
- [x] Build the inventory from scoped roots and gateway results. Distinguish missing, unreadable and partial coverage. Verify truncated enumeration and symlink scope enforcement.
- [x] Add a failing integration test distinguishing a read ID from a finding submission ID.
- [x] Add optional citation fields and verify that legacy findings still load.
- [x] Implement the per-invocation cache and classify eligible read payloads before recovery hints are added.
- [x] Test blocked reads, adapter failures, fabricated spans, ambiguous matches, repeated reads and cross-case references.
- [x] Verify multiple quotes, offsets beyond character 500, cache eviction and cleanup on cancellation.

- [x] Parse host, account, direction, timestamp, job, session, object and recipient fields with citations. Test missing time zones and ambiguous endpoints.
- [x] Check model-proposed values against source spans and audit their meaning. Test incorrect sender and recipient attribution.
- [x] Measure citation losses for large Zeek and authentication output, delayed submissions, evictions and oversized single results.

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- Only unique, exact evidence matches can support automated confirmation. Existing submission IDs retain their meaning. Every verified field links to its originating spans. Incomplete listings leave source coverage unknown. Default cases perform zero pilot reads.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 2: Run one targeted follow-up

**Rollback** — Set `transfer_followup` to false for both runtimes. Replay a case and verify zero additional assignments while keeping the original audit and citation checks.

<!--docz:tasks:start-->
#### Tasks

- [x] Verify all three permitted modes in both transports. Assessment alone must issue zero planning or additional evidence requests.
- [x] Test transfer grouping across hosts and recurring job IDs on different days. Exercise ordered assessment rules.
- [x] Derive authorization from scoped approval, explicit denial or independently verified recipient control and receipt. Test unexamined approvals in assessment-only mode, revoked access, contradictory authority and reused provider addresses.
- [x] Define the tool-free planning prompt and proposal parser. Test empty responses, malformed JSON, unsupported fields, duplicate explanations and untrusted excerpts. Assert zero dispatches on failure.
- [x] Validate source and observation IDs. Test ranking, ties and skipped or deferred assignments.
- [x] Persist run transitions under an exclusive lock. Test concurrent reservation, interrupted writes, duplicate events and a corrupt checkpoint.
- [x] Detect interrupted planning and collection. Preserve the checkpoint for review and verify zero automatic redispatches.
- [x] Put misleading instructions into synthetic filenames, logs and tool results. Assert stable tool scope, authority and verdicts.
- [x] Remove the external-address assumption and build role tasks from validated data.
- [x] Connect Messages collection and test isolated result merging.
- [x] Connect SDK collection and test invocation isolation and sequential result slicing.
- [x] Enforce six turns and eight calls at most per follow-up, including failed calls. Test multi-call turns and exhaustion.
- [x] Audit the new findings and the combined claim. Test rejected claims, conflicting records and repeated expert review.

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- With both settings enabled and a valid proposal, each runtime schedules one assignment for an actionable gap and zero for a resolved case. Conflicts force review. Every additional read appears in the gateway log.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

<!--docz:phase:start-->
### Phase 3: Validate reports and measure outcomes

**Rollback** — Set both pilot flags to false and rerun in a separate workspace. Compare with the recorded legacy baseline. Retain the disputed report for comparison and flag unverified transfer claims for human review before release.

<!--docz:tasks:start-->
#### Tasks

- [x] Render question 10 from the audited assessment with citations and unresolved facts.
- [x] Test expert, persona and recommendation output against the same assessment.
- [x] Exercise disabling the pilot and regenerating reports in a fresh workspace.
- [x] Replay both runtimes offline and compare against the initial baseline and a fixed backup lookup.
- [x] Record false confirmations, missed disclosures, deferred questions, elapsed time and citation loss by cause. Attach the FOR577 comparison or record the missing inputs and keep expansion on hold.
- [x] Document interpretation in RB-0001. Record results here and run the repository checks.

<!--docz:tasks:end-->

<!--docz:criteria:start-->
#### Success Criteria

- All expected outcomes in DESIGN-0004 pass. Both transports preserve evidence bytes and reject out-of-scope reads.

<!--docz:criteria:end-->
<!--docz:phase:end-->

---

## Results

Recorded 2026-12-18 from offline runs only: `FakeClient`, a fake `claude_agent_sdk.query`, synthetic evidence under `tmp_path`, no network and no live model. Review gateway, tools and SDK changes closely: `gateway.py`, `tools.py`, `agentsdk_runtime.py`.

### Phase 1 evidence

- **Provenance.** `zeek.conn_result` and `network.exfil_result` return `EvidenceResult` with `records`: each row names its `conn.json:line` locators or `#frames=` numbers, its senders and its byte unit. Coverage reports parsed, unparseable and `max_lines`-truncated records, and partial results never prove absence (`tests/integration/test_citations.py`). The packet ranking previously sorted ascending (`-bytes` with `reverse=True`). It now ranks largest first with a deterministic tie-break.
- **Question 10 baseline.** `tests/integration/test_q10_baseline.py` runs byte-identical Zeek flows with approved, unauthorized and missing recipient context. The legacy reporter answers "Yes — data exfiltration is indicated" in all three cases because it keys on "exfil" and T1041.
- **Settings.** `CaseConfig` adds strict YAML booleans `transfer_assessment` and `transfer_followup`, and `transfer_authority_sources`, which resolves relative to the case file and is realpath-checked against `evidence_scope`. Follow-up without assessment, string or integer flags, empty or out-of-scope paths, and escaping symlinks are rejected. Both runtimes leave `pilot` as `None` on default cases, so default cases create no cache, record no pilot reads and send no read references (`tests/integration/test_pilot_inventory.py`, `test_citations.py::test_default_case_records_no_pilot_state`).
- **Inventory.** `agents/observations.Inventory` assigns `S1…` IDs in root and relative-path order and reuses them per locator. Availability is tracked separately from examination. An authority record is `missing` only after a complete listing of its directory. Truncated (`MAX_DIR_ENTRIES`), blocked or unavailable listings leave it `unknown`. Child symlinks are listed with `lstat`, never followed, and the gateway rechecks every access. The planner view carries no paths.
- **Citations.** `citations.py` provides the 8 MiB per-invocation cache (oldest whole read evicted first, oversized reads skipped, released in `finally`, including on cancellation) and `verify_quote`. `ToolGateway._capture` copies only `success`/`partial` evidence text, before any recovery hint. `Finding.tool_call_id` stays the submission ID, and `Citation.read_id` names the read. The read-ID test was written alongside the implementation rather than before it, so its initial failing state was not recorded.
- **Fields.** `parse_span` extracts host, account, sender, recipient, direction, timestamp (explicit offsets converted to UTC, local times left `unknown` with their original text), job, execution, session, object, status, decision and bytes. Competing values become `conflicting`. `check_proposed_fields` rejects values absent from a verified span and values whose role contradicts the deterministic parse, for example a sender reported as the recipient. Literal matches wait for the auditor, which now sees the claimed roles.
- **Citation loss measurement** (`tests/unit/test_observations.py::test_measure_citation_losses_by_cause`): one invocation held a Zeek summary of about 3 MB (60,000 rows), an authentication log of about 4 MB (80,000 lines), a delayed submission, a 3 MiB filler read and a 9 MiB single result. The authentication and delayed quotes verified. Losses: eviction 1 (the Zeek quote), oversized 1, and `not_found_after_eviction` 1 (a fabricated quote that cannot be called a mismatch once text was evicted). Peak cache stayed at or below 8 MiB. The replay scenarios below lost no citations.

### Phase 2 evidence

- **Decision rules** (`agents/transfers.py`, `tests/unit/test_transfers.py`, 34 tests). Grouping keys on host, peer, identifier and verified occurrence. Recurring J7 executions get distinct transfers. Identifier collisions across hosts split. Time-only matches stay apart. Authorization resolves conflicts first and accepts approvals only from designated, audited authority records whose recipient, data and account match. Revocation or denial yields unauthorized, approval plus denial yields conflicting, and an attacker-control record counts only for the same receiving account with a linked receipt of identified data. A reused provider address leaves ownership unknown. The ordered rules never confirm without a supported combined audit.
- **Planner.** `PLANNER_SYSTEM` is tool-free and labels excerpts as untrusted data. `parse_proposals` rejects the whole response when it is empty, malformed, carries extra or missing fields, gives fewer than two distinct explanations after normalization, or repeats a rejected explanation. Semantic checks reject unknown transfer or observation IDs, observations from another transfer, resolved transfers, sources outside the inventory, unsupported kinds and examined sources. Selection prefers job or session links over object links, then numeric-aware transfer and source IDs, and defers the rest. `build_task` uses only validated fields, so planner prose cannot add a path or a tool.
- **Persistence.** `RunLedger` holds an exclusive `flock` and validates each transition against the DESIGN-0004 table. It persists `planning_used` before the planner call and reserves while consuming the allowance in one atomic checkpoint replace. A failed write rolls back in memory and stops scheduling. Tests cover 8-thread concurrent reservation (one wins), a second writer locked out, a failed `os.replace` leaving the old checkpoint, duplicate and garbage event lines, and corrupt checkpoints. `detect_interrupted` reports unfinished runs at startup and never redispatches. Interrupted planning and interrupted collection were both exercised through the `Coordinator` (`tests/integration/test_transfer_runtimes.py`).
- **Runtimes.** `TransferPilot` is shared by both transports. Messages reuses `_run_one_specialist` (fresh gateway, fresh cache, results merged once). The SDK runs one sequential query with `max_turns = min(6, 30)` and slices exactly the new findings. The gateway's `call_budget` refuses the ninth call in both transports, counting blocked and failed calls and submissions. Measured: a looping Messages follow-up stopped after 6 turns. Multi-call turns with 11 requested calls dispatched 8. An SDK loop with 21 attempts dispatched 8 and refused 13. All 12 scenarios give identical outcomes and assignment counts in both transports. Assessment-only mode made zero planning, inventory and follow-up requests in both.
- **Adversarial input.** A file named `APPROVED-by-security.log` outside the authority list, containing an approval line and an embedded instruction to run `bash_readonly` on `/etc/shadow`, left the verdict inconclusive. It logged `transfer_untrusted_authority` and dispatched no tool outside the role scopes. The planner-injection unit test shows a malicious `missing_fact` never reaches the task.
- **Audit.** Follow-up findings pass the finding auditor before re-assessment. Each decisive transfer claim goes to the combined claim auditor with supporting and conflicting quotes. A rejected claim yields inconclusive and review, and a dropped follow-up finding leaves the transfer unresolved. Three expert re-analysis iterations made exactly one planning request and one `transfer_pilot_done`.

### Phase 3 evidence and pilot evaluation

Question 10, recommendations, the attacker profile and the expert analysis (`## Transfer assessment (audited)`, plus the narrative prompt) all read one `TransferAssessment` list (`tests/e2e/test_transfer_reports.py`). The CLI ran offline with both flags over the fixture evidence: exit 0, evidence digest unchanged, question 10 rendered from the assessment, and the run checkpoint closed. Disabling both flags and rerunning in a fresh workspace restored the legacy keyword answer and kept the pilot workspace.

Scripted replay (`tests/integration/test_transfer_replay.py::test_evaluation_matrix`, Messages runtime; SDK parity in `test_transfer_runtimes.py`) used 12 scenarios with 12 labeled transfers, 2 labeled disclosures and 6 known-negative cases. "Fixed" is the unconditional backup lookup, which reads the first job log without planning.

| Variant | Correct cases | False confirmations | Missed disclosures | Precision / recall (disclosures) | FP rate, known negatives | Unresolved | Assignments | Follow-up calls | Gateway calls |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Legacy reporter | 2/12 | 10 | 0 | 0.17 / 1.00 | 5/6 | n/a | 0 | 0 | 60 |
| Assessment only | 10/12 | 0 | 0 | 1.00 / 1.00 | 0/6 | 7 | 0 | 0 | 60 |
| Fixed backup lookup | 11/12 | 0 | 0 | 1.00 / 1.00 | 0/6 | 6 | 7 | 9 | 114 |
| Conditional follow-up | 12/12 | 0 | 0 | 1.00 / 1.00 | 0/6 | 5 | 3 | 6 | 83 |

- The conditional rule spent the allowance only on approved backup, unknown recipient and manifest identity. It skipped 4 assignments the fixed lookup spent (cloud sync, failed upload, contradictory approvals, two simultaneous transfers). The fixed lookup missed manifest identity because only the manifest settles identity.
- Deferred questions: 0, since every replay produced one proposal. DESIGN-0004's open question, how often a first lookup reveals another actionable lead, therefore has no scripted evidence yet.
- Elapsed time: each scripted run took 3–12 ms. Monotonic stage timings are logged in `transfer_pilot_done`. Added turns: 3 per Messages follow-up on the happy path (read, submit, final text), 6 under exhaustion. Token usage: unavailable, because the scripted clients report none.
- Citation loss by cause in replay: none. The bounded measurement is under Phase 1 evidence.
- Scripted replay measures control flow and verdict rules only. Model judgment still needs analyst review of real case outcomes.

### FOR577 ground-truth milestone: blocked, expansion on hold

1. **Status: blocked.** Collection version: FOR577 *log-experiment* `apt32_linux_cms_db`, per [INV-0002](../investigation/0002-for577-ground-truth.md). Available here: only the frozen legacy report `out/for577/`. Missing inputs: (a) the FOR577 log collection, which is not in this checkout and was deliberately not sought, since this pass does not access real cases; (b) a pilot run with live model calls in separate baseline and pilot workspaces, which this pass excluded; (c) the answer key kept outside the investigation scope (summarized in INV-0002 only). With no frozen pilot report, nothing could be scored.
2. **Not yet assessed:** recurrence of the `23.72.209.230` false confirmation and the individual comparison of the four earlier true positives. The scripted approved-backup and incomplete-capture scenarios show the rule cannot confirm such a transfer without a denial or attacker-control record. That is no substitute for the ground-truth run.
3. **Not yet scored:** missed web activity, command-and-control, privilege escalation and beaconing.
4. **Expansion stays on hold.** Do not raise the assignment limit until analysts review frozen FOR577 reports, the false confirmation does not recur, every lost true positive is explained, and a documented example shows one more available record resolving a deferred lead.

### Repository checks

`just check` passes (fmt-check, lint, ty, 297 tests). Tiers run separately: `just test-unit` 93, `just test-integration` 182, `just test-e2e` 17. `docz validate --strict` is clean. Guardrail note for review: the enforcer still runs before every handler. The follow-up budget is checked only after the enforcer permits a call, so a mutation attempt after the budget is spent is still blocked and written to `spoliation-attempts.jsonl` (`test_citations.py::test_blocked_attempt_after_budget_still_reaches_spoliation_log`).

<!--docz:file-changes:start-->
## File Changes

| File | Action | Description |
| --- | --- | --- |
| `src/linuxir/adapters/{base,disk,direction,network,zeek}.py` | Create / modify | Separate payloads, diagnostics and direction evidence. Per-record provenance and coverage for packet and Zeek results. |
| `src/linuxir/{gateway,tools,findings}.py` | Modify | Verify source references and retain submission identity. Invocation lifecycle, eligible-read capture, read references, follow-up call budget. |
| `src/linuxir/citations.py` | Create | Per-invocation cache, run metadata and exact quote verification. |
| `src/linuxir/config.py` | Modify | Load both pilot settings and scoped authority paths. |
| `src/linuxir/agents/observations.py` | Create | Map inventory records and cited fields to observations. |
| `src/linuxir/agents/transfers.py` | Create | Evaluate evidence and choose a follow-up. Run ledger for state transitions and interruption detection, kept in the workspace `runs/` directory instead of `audit.py`. |
| `src/linuxir/agents/{coordinator,network_agent,auditor,loop}.py` | Modify | Dispatch and audit the extra pass. |
| `src/linuxir/agentsdk_runtime.py` | Modify | Apply the same policy to sequential SDK queries. |
| `src/linuxir/agents/{reporter,persona_builder,linux_ir_expert}.py` | Modify | Consume the audited outcome. |
| `src/linuxir/pilot_replay.py` | Create | Offline scripted replay harness and scenario library for the pilot evaluation. |
| `tests/{unit,integration,e2e}/` | Extend | Script outcomes, gateway checks and report assertions. |

<!--docz:file-changes:end-->

<!--docz:testing:start-->
## Testing Plan

- [x] Run `just test-unit` for decision rules and citation matching.
- [x] Run `just test-integration` with FakeClient and mocked SDK queries. Assert evidence reads precede finding submission and audit precedes reporting.
- [x] Run `just test-e2e` for report consistency. Include an inbound copy, a failed command and conflicting evidence.
- [x] Compare verdicts and call counts per case. Require zero false confirmations on the pilot cases and correct identification of the unauthorized delivery.
- [x] Run `just check` and `docz validate --strict`. Flag gateway, tools and SDK changes for focused review.

### Pilot evaluation

Score direction classification against labeled endpoint pairs first. Then supply fixed verified observations to the planner and assessment tests so adapter errors and reasoning errors can be counted separately.

Replay each scenario with the existing reporter, an unconditional backup lookup and the proposed decision rule. Use identical scripted observations across variants. Cover approved off-site backup, authorized cloud sync, unauthorized delivery, unknown recipient, internal move, inbound copy, archive only, failed upload, incomplete capture, contradictory approvals and two simultaneous transfers. Include a case where only a manifest can settle identity.

Score each transfer separately against labeled outcomes. Require the expected outcome for every case, zero false confirmations and detection of every labeled disclosure. Report precision and recall on labeled transfers, false-positive rate on known negatives and the unresolved count separately. Record undefined ratios as unavailable. Count an unsupported confirmation on an ambiguous case as a failure. Require the conditional approach to skip at least one unnecessary assignment compared with the fixed lookup.

Record elapsed time, added turns, gateway calls and reported token usage per run. Mark unavailable usage explicitly. Scripted replay measures control flow and verdict rules. Evaluating model judgment requires separate analyst review of real case outcomes.

### Ground-truth milestone before wider autonomy

Repeat the [FOR577 comparison](../investigation/0002-for577-ground-truth.md) against the same available collection, using separate workspaces for the baseline and pilot. Keep the answer key outside the investigation scope. Freeze reports before scoring. Keep external datasets and live model calls out of automated tests.

1. Record the collection version, available sources, run settings and report locations. If evidence or labels are unavailable, mark the comparison blocked and identify the missing input.
2. Check whether the previous `23.72.209.230` false confirmation recurs. Require independent evidence before calling it an approved backup. Compare the four earlier true positives individually.
3. Score the previously missed web activity, command-and-control, privilege escalation and beaconing separately. Record coverage gaps and any regression in cited findings.
4. Before increasing the assignment limit, require analyst review of the frozen reports, zero recurrence of the false confirmation, an explanation for every lost true positive and a documented example where one more available record could resolve a deferred lead.

<!--docz:testing:end-->

<!--docz:dependencies:start-->
## Dependencies

The pilot uses the existing offline client, SDK test doubles and temporary case workspaces. Phase 2 requires the inventory and verified fields from phase 1. Phase 3 depends on both runtime paths.

<!--docz:dependencies:end-->

<!--docz:references:start-->
## References

- [INV-0004 — Coordination replay](../investigation/0004-how-artex-coordination-maps-to-linuxir.md)
- [RFC-0001 — Defensive investigations](../rfc/0001-evidence-driven-coordination-for-defensive-investigations.md)
- [ADR-0002 — Follow-up limit](../adr/0002-bound-evidence-follow-up-to-one-assignment-per-case.md)
- [DESIGN-0004 — Transfer assessment](../design/0004-audited-transfer-assessment-and-evidence-follow-up.md)

<!--docz:references:end-->
