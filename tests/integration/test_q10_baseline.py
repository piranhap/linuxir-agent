"""Legacy question 10 baseline for identical flows (IMPL-0004 phase 1).

Three cases share byte-identical synthetic Zeek flow records under ``tmp_path`` and differ
only in recipient context: an approval record, an unauthorized-receipt record, or nothing.
The legacy reporter answers from finding keywords, so its answer cannot depend on that
context. These assertions freeze the baseline that the audited assessment is compared to.
"""

from __future__ import annotations

import json

import pytest

from linuxir.adapters import zeek
from linuxir.agents import reporter
from linuxir.agents.coordinator import InvestigationResult
from linuxir.config import CaseConfig
from linuxir.findings import Confidence, Finding

FLOWS = [
    {"ts": 1797555605.0, "uid": "C1", "id.orig_h": "10.42.0.5", "id.orig_p": 50000,
     "id.resp_h": "203.0.113.9", "id.resp_p": 443, "proto": "tcp", "orig_bytes": 4_000_000,
     "resp_bytes": 900, "local_orig": True, "local_resp": False, "conn_state": "SF"},
]  # fmt: skip

CONTEXT = {
    "approved": "2026-12-17T00:00:00Z approval=granted user=svc recipient=203.0.113.9 "
    "data=/srv/db.tar action=upload window=2026-12-18",
    "unauthorized": "2026-12-18T02:00:09Z account=drop-77 recipient=203.0.113.9 "
    "object=/srv/db.tar status=received controller=attacker",
    "missing": None,
}


def _case(tmp_path, label: str):
    ev = tmp_path / label / "ev"
    ev.mkdir(parents=True)
    (ev / "conn.json").write_text("\n".join(json.dumps(r) for r in FLOWS) + "\n")
    if CONTEXT[label]:
        (ev / "context.log").write_text(CONTEXT[label] + "\n")
    case = CaseConfig(
        case_id=f"q10-{label}",
        evidence_scope=(ev.resolve(),),
        workspace=tmp_path / label / "ws",
        internal_networks=(),
    )
    flow_text = zeek.conn_result([ev]).evidence_text
    flow = Finding(
        id="flow",
        title="Large outbound transfer to 203.0.113.9 — possible exfil",
        description="4 MB sent to an external endpoint.",
        technique="T1041",
        confidence=Confidence.MEDIUM,
        source_tool_output=flow_text,
        tool_call_id="sub-flow",
        agent="network",
    )
    findings = [flow]
    if CONTEXT[label]:
        findings.append(
            Finding(
                id="context",
                title=f"Recipient context record ({label})",
                description="Context for the flow recipient.",
                confidence=Confidence.MEDIUM,
                source_tool_output=CONTEXT[label],
                tool_call_id="sub-ctx",
                agent="log",
            )
        )
    result = InvestigationResult(case=case, all_findings=findings, confirmed_findings=findings)
    return result


def _q10(result) -> str:
    answers = reporter.build_compromise_answers(result)
    return answers.split("### 10.")[1].split("### 11.")[0]


@pytest.mark.parametrize("label", ["approved", "unauthorized", "missing"])
def test_legacy_question10_ignores_recipient_context(tmp_path, label):
    q10 = _q10(_case(tmp_path, label))
    # Baseline: an affirmative answer driven by the "exfil" keyword and T1041, identical
    # for approved, unauthorized and missing context.
    assert "**Yes — data exfiltration is indicated: Large outbound transfer" in q10
    assert "approval" not in q10.lower() and "unresolved" not in q10.lower()


def test_flow_bytes_are_identical_across_cases(tmp_path):
    texts = {label: (_case(tmp_path, label).case.evidence_scope[0] / "conn.json").read_bytes()
             for label in CONTEXT}  # fmt: skip
    assert len(set(texts.values())) == 1
