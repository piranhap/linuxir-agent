---
id: INV-0004
title: "How ARTEX coordination maps to LinuxIR"
status: Concluded
author: Piranha
created: 2026-12-18
---

<!-- markdownlint-disable-file MD025 MD041 -->

# INV-0004: How ARTEX coordination maps to LinuxIR

<!--toc:start-->
<!-- markdownlint-capture -->
<!-- markdownlint-disable MD013 -->
- [Question](#question)
- [Hypothesis](#hypothesis)
- [Context](#context)
- [Approach](#approach)
- [Environment](#environment)
- [Findings](#findings)
  - [What causes the next assignment in ARTEX?](#what-causes-the-next-assignment-in-artex)
  - [Where LinuxIR makes decisions](#where-linuxir-makes-decisions)
  - [Offline replay and citation check](#offline-replay-and-citation-check)
- [Conclusion](#conclusion)
- [Recommendation](#recommendation)
- [References](#references)
<!-- markdownlint-restore -->
<!--toc:end-->

<!--docz:question:start-->
## Question

Can LinuxIR adapt ARTEX’s task completion feedback to investigate an outbound transfer with one model?

<!--docz:question:end-->

<!--docz:hypothesis:start-->
## Hypothesis

LinuxIR can reuse its role prompts, gateway and auditor if the coordinator can preserve the reason for a follow-up and trace the answer to the evidence read.

<!--docz:hypothesis:end-->

<!--docz:context:start-->
## Context

**Triggered by:** [RFC-0001](../rfc/0001-evidence-driven-coordination-for-defensive-investigations.md) proposed cross-role follow-up. The FOR577 false positive in [INV-0002](0002-for577-ground-truth.md) gives us a concrete decision to test.

<!--docz:context:end-->

<!--docz:approach:start-->
## Approach

1. Trace scheduling, planner state and worker sessions in the public ARTEX archive. The comparison uses static source inspection. Upstream was unavailable, so conclusions apply to this archive.
2. Trace both LinuxIR entry points through collection, audit, correlation and reporting.
3. Reproduce the forced correlation gap from `test_expert_reanalysis_loop` with the offline client. Count audit events between iteration starts and join each finding to its logged call.

<!--docz:approach:end-->

<!--docz:environment:start-->
## Environment

| Component | Version / Value |
| --- | --- |
| ARTEX | furs0x community archive, based on v0.3.15, [snapshot 90ff53758e](https://github.com/furs0x/ARTEX/commit/90ff53758ec5503c56a592066816965beca81fa8) verified against all four reviewed files on 2026-12-18 |
| LinuxIR | 7f40ffe plus the working tree staging correction |
| Replay | Python 3.14, FakeClient, demo responder, temporary workspace |

<!--docz:environment:end-->

<!--docz:findings:start-->
## Findings

### What causes the next assignment in ARTEX?

The archive describes a shared asset inventory and a per-task graph linking questions, work and results. The engine starts a planner loop and worker loops. Workers claim pending work. Completion signals the planner, which also receives periodic wake-ups. Each planning round consumes accumulated events and a fresh view of task state. This gives the planner a chance to change the next assignment. [Architecture](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/README_EN.md) · [Engine](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/server/engine.go#L763-L966) · [Completion notification](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/server/engine.go#L1155)

The planner keeps a task-specific checklist in memory across rounds. A worker session is keyed to an individual assignment and gets its own temporary checklist. The shared record lets separate conversations build on prior results. These are application roles. The scheduling logic alone says nothing about a model’s internal architecture. [Planner state](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/agent/planner.go#L108-L117) · [Planning input](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/agent/planner.go#L382-L462) · [Worker session](https://github.com/furs0x/ARTEX/blob/90ff53758ec5503c56a592066816965beca81fa8/agent/worker.go#L467-L506)

### Where LinuxIR makes decisions

A role supplies a system prompt, tools and a task. Within a run, the model can choose its next read from earlier results. Across runs, Python builds the initial assignments from the available evidence. Disk and logs run by default. Memory and network depend on discovered artifacts. [Agent](../../src/linuxir/agents/base.py) · [Tool loop](../../src/linuxir/agents/loop.py)

| Decision | Messages API | Subscription SDK |
| --- | --- | --- |
| Model selection | All four collection roles use the reasoning model. Review uses Opus and audit uses Haiku by default. | One model override applies across queries, otherwise the SDK selects the default. |
| Collection | Parallel tasks have separate gateways and conversations. Results merge in plan order. | Sequential queries share a gateway. Each receives its assigned prompt and task. The runtime slices the findings list after each query. |
| After audit | The expert can trigger one further review if at least two roles contributed confirmed findings and correlation found no links. | The runtime writes the expert result and finishes, even if the expert requested another review. |

The Messages coordinator reads prior corrections and logs their length. Its second iteration correlates the same confirmed findings and repeats expert review. An unrelated correlation can suppress this trigger even when the transfer question remains open. [Coordinator](../../src/linuxir/agents/coordinator.py) · [Expert rule](../../src/linuxir/agents/linux_ir_expert.py#L194) · [SDK](../../src/linuxir/agentsdk_runtime.py) · [Models](../../src/linuxir/llm.py)

### Offline replay and citation check

With correlation forced empty, iteration one logged two collection starts, eleven gateway calls including six finding submissions, five confirmations and one rejection. Iteration two logged zero collection starts, zero gateway calls and zero finding audits. This replay exercises control flow with scripted findings. It measures neither live model accuracy nor subscription behavior.

All six `Finding.tool_call_id` values joined to `record_finding`. That field identifies the submission. The quoted output comes from the submission payload, and the gateway logs only the first 500 characters of a successful result. A later reviewer needs a separate link to the originating read to check a quote beyond that excerpt. [Finding handler](../../src/linuxir/tools.py#L257) · [Gateway](../../src/linuxir/gateway.py#L216) · [Auditor](../../src/linuxir/agents/auditor.py)

To repeat from the repo root with the development environment active, run the following offline probe.

```python
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, "tests/integration")
from test_orchestrator import _coord, _events

with TemporaryDirectory() as workspace, patch(
    "linuxir.agents.coordinator.correlate_findings", return_value=[]
):
    result = _coord(Path(workspace)).run()
    events = _events(result.case)
    counts = {}
    for event in events:
        if event["kind"] == "iteration_start":
            current = counts[event["iteration"]] = Counter()
        if counts:
            current[event["kind"]] += 1
    ids = {finding.tool_call_id for finding in result.all_findings}
    print(counts)
    print(Counter(e["tool"] for e in events if e["kind"] == "tool_call"
                  and e["tool_call_id"] in ids))
```

<!--docz:findings:end-->

<!--docz:conclusion:start-->
## Conclusion

**Answer:** Yes. A single model can perform the pilot. The missing behavior is a coordinator decision after audit that schedules a new evidence read and preserves its relationship to the original question. The current reanalysis flag cannot express that decision.

<!--docz:conclusion:end-->

<!--docz:recommendation:start-->
## Recommendation

Use a case-local record of the question, originating observations, pending check and outcome. Start with one additional assignment per case. Reuse the scoped log role to check a specific backup record through the gateway. Preserve a distinct source-read reference and verify the quoted span against the returned text before discarding it. Audit new findings and the combined claim. Stop with an explicit unknown when collection is incomplete.

Compare against a fixed lookup on identical cases. Additional scheduling complexity is justified only if different observations lead to different useful checks or avoid unnecessary reads. Keep evidence and task history isolated by case.

<!--docz:recommendation:end-->

<!--docz:references:start-->
## References

- [ARTEX archive and version statement](https://github.com/furs0x/ARTEX)
- [LinuxIR orchestration test](../../tests/integration/test_orchestrator.py#L131)
- [SDK tool boundary tests](../../tests/integration/test_subscription_runtime.py)

<!--docz:references:end-->
