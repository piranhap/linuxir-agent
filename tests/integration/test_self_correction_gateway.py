"""Day-4 self-correction at the gateway and agent-loop levels.

The pure detector and reconciliation are unit-tested in
``tests/unit/test_self_correction.py``; here the hint must be appended to the gateway
result, recorded and audited, and reach the model on the agent loop's next turn.
"""

from __future__ import annotations

import json
from pathlib import Path

from linuxir.agents.loop import run_agent
from linuxir.audit import JSONLAuditLogger
from linuxir.config import CaseConfig
from linuxir.gateway import ToolGateway
from linuxir.llm import FakeClient, text, tool_call
from linuxir.tools import build_tools

# -- 2. gateway integration: hint appended to result + recorded + audited ---------


def _empty_case(tmp_path: Path) -> CaseConfig:
    ev = tmp_path / "evidence"
    ev.mkdir()
    return CaseConfig(case_id="sc", evidence_scope=(ev.resolve(),), workspace=tmp_path / "ws")


def test_dispatch_appends_hint_and_logs(tmp_path) -> None:
    case = _empty_case(tmp_path)
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())

    out = gw.dispatch("persistence_check_cron", {}, agent="disk")
    assert "[self-correction]" in out  # fed back to the model
    assert [c.trigger for c in gw.context.corrections] == ["empty_persistence_result"]

    events = [
        json.loads(line) for line in (case.audit_dir / "tool-calls.jsonl").read_text().splitlines()
    ]
    assert any(
        e.get("kind") == "self_correction" and e["tool"] == "persistence_check_cron" for e in events
    )


# -- the loop actually feeds the hint to the model next turn ----------------------


def test_agent_loop_receives_self_correction(tmp_path) -> None:
    case = _empty_case(tmp_path)
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())

    def responder(kwargs):
        # turn 0: call the (empty) cron check; turn 1: finish.
        assistants = sum(1 for m in kwargs["messages"] if m.get("role") == "assistant")
        if assistants == 0:
            return tool_call(("t1", "persistence_check_cron", {}))
        return text("done")

    res = run_agent(
        FakeClient(responder=responder),
        agent_name="disk",
        system="host-based persistence",
        tool_names=["persistence_check_cron"],
        task="find persistence",
        gateway=gw,
        model="m",
        thinking=False,
    )
    # the tool_result returned to the model carries the recovery guidance
    tool_results = [
        b
        for m in res.messages
        if m.get("role") == "user" and isinstance(m.get("content"), list)
        for b in m["content"]
        if isinstance(b, dict) and b.get("type") == "tool_result"
    ]
    assert any("[self-correction]" in tr["content"] for tr in tool_results)
