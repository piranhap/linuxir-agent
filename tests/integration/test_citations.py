"""Verified citations through the gateway (IMPL-0004 phase 1).

Every test builds a synthetic evidence tree under ``tmp_path`` and dispatches through
``ToolGateway.dispatch`` so the enforcer, the cache and the finding handler run together.
"""

from __future__ import annotations

import json

import pytest

from linuxir.audit import JSONLAuditLogger
from linuxir.citations import PilotRun
from linuxir.config import CaseConfig
from linuxir.findings import Finding
from linuxir.gateway import ToolGateway, is_blocked, is_budget_exhausted
from linuxir.tools import build_tools

H = "test hypothesis"


def _gateway(tmp_path, *, pilot: bool = True, name: str = "case") -> ToolGateway:
    root = tmp_path / name
    (root / "ev").mkdir(parents=True)
    case = CaseConfig(
        case_id=name,
        evidence_scope=((root / "ev").resolve(),),
        workspace=root / "out",
        transfer_assessment=pilot,
    )
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())
    if pilot:
        gw.attach_pilot(PilotRun(mode="assessment"))
    return gw


def _ev(gw: ToolGateway):
    return gw.case.evidence_scope[0]


def _read(gw: ToolGateway, path) -> str:
    gw.dispatch("read_evidence_file", {"path": str(path), "hypothesis": H})
    assert gw.context.last_read is not None
    return gw.context.last_read[0]


def _record(gw: ToolGateway, fid: str, citations=None, source="", fields=None) -> Finding:
    inp = {
        "id": fid,
        "title": fid,
        "description": "d",
        "confidence": "MEDIUM",
        "source_tool_output": source,
        "hypothesis": H,
    }
    if citations is not None:
        inp["citations"] = citations
    if fields is not None:
        inp["fields"] = fields
    gw.dispatch("record_finding", inp)
    return gw.context.findings[-1]


def test_read_id_is_distinct_from_submission_id(tmp_path):
    gw = _gateway(tmp_path)
    (_ev(gw) / "job.log").write_text("job=J7 status=completed\n")
    with gw.invocation("log"):
        read_id = _read(gw, _ev(gw) / "job.log")
        f = _record(gw, "j7", [{"quote": "job=J7 status=completed"}])
    [c] = f.citations
    assert c.verified and c.read_id == read_id
    assert f.tool_call_id and f.tool_call_id != read_id  # submission keeps its own meaning
    assert (c.start, c.end) == (0, 23)
    events = [json.loads(x) for x in gw.case.audit_dir.joinpath("tool-calls.jsonl").open()]
    checked = [e for e in events if e.get("kind") == "citations_checked"]
    assert any(e.get("submission_id") == f.tool_call_id for e in checked)


def test_legacy_findings_still_load():
    legacy = {
        "id": "old",
        "title": "t",
        "description": "d",
        "confidence": "HIGH",
        "source_tool_output": "x",
        "tool_call_id": "abc",
    }
    f = Finding.model_validate(legacy)
    assert f.citations == [] and f.proposed_fields == []
    assert Finding.model_validate_json(f.model_dump_json()).tool_call_id == "abc"


def test_default_case_records_no_pilot_state(tmp_path):
    gw = _gateway(tmp_path, pilot=False)
    (_ev(gw) / "a").write_text("alpha")
    with gw.invocation("disk") as cache:
        assert cache is None
        _read(gw, _ev(gw) / "a")
        assert gw.read_reference() is None
        f = _record(gw, "a", [{"quote": "alpha"}], source="alpha")
    assert f.citations == []


def test_blocked_and_failed_reads_are_ineligible(tmp_path):
    gw = _gateway(tmp_path)
    secret = tmp_path / "outside.txt"
    secret.write_text("outside secret")
    with gw.invocation("disk"):
        out = gw.dispatch("read_evidence_file", {"path": str(secret), "hypothesis": H})
        assert is_blocked(out) and gw.context.last_read is None
        missing_id = _read(gw, _ev(gw) / "missing")
        f = _record(
            gw,
            "x",
            [
                {"quote": "outside secret"},
                {"quote": "[not found]"},
                {"quote": "[not found]", "read_id": missing_id},
            ],
        )
    assert [c.result for c in f.citations] == ["mismatch", "mismatch", "ineligible"]
    assert not any(c.verified for c in f.citations)


def test_recovery_hint_text_is_not_citable(tmp_path):
    gw = _gateway(tmp_path)
    with gw.invocation("net"):
        out = gw.dispatch(
            "network_detect_exfil", {"pcap": str(_ev(gw) / "x.pcap"), "hypothesis": H}
        )
        f = _record(gw, "hint", [{"quote": out.splitlines()[-1]}])
    assert not f.citations[0].verified


def test_fabricated_and_ambiguous_quotes(tmp_path):
    gw = _gateway(tmp_path)
    (_ev(gw) / "auth.log").write_text("Accepted password for bob\nAccepted password for bob\n")
    with gw.invocation("log"):
        rid = _read(gw, _ev(gw) / "auth.log")
        f = _record(
            gw,
            "amb",
            [
                {"quote": "Accepted password for alice"},
                {"quote": "Accepted password for bob"},
                {"quote": "Accepted password for bob", "read_id": rid},
                {"quote": "Accepted password for bob", "read_id": rid, "start": 26, "end": 51},
                {"quote": "Accepted password for bob\nAccepted password for bob"},
                {"quote": "Accepted password for alice", "read_id": rid, "start": 0, "end": 27},
            ],
        )
    assert [c.result for c in f.citations] == [
        "mismatch",
        "ambiguous",
        "ambiguous",
        "verified",
        "verified",
        "mismatch",  # a reference never overrides a text mismatch
    ]


def test_repeated_reads_count_one_span(tmp_path):
    gw = _gateway(tmp_path)
    (_ev(gw) / "j").write_text("job=J1 status=failed")
    with gw.invocation("log"):
        _read(gw, _ev(gw) / "j")
        _read(gw, _ev(gw) / "j")
        f = _record(gw, "j", [{"quote": "status=failed"}])
    assert f.citations[0].verified


def test_cross_invocation_and_cross_case_references(tmp_path):
    gw = _gateway(tmp_path)
    other = _gateway(tmp_path, name="other")
    (_ev(gw) / "a").write_text("alpha beta")
    (_ev(other) / "a").write_text("alpha beta")
    with gw.invocation("disk"):
        first = _read(gw, _ev(gw) / "a")
    with other.invocation("disk"):
        foreign = _read(other, _ev(other) / "a")
    with gw.invocation("log"):
        f = _record(
            gw,
            "x",
            [
                {"quote": "alpha", "read_id": first},
                {"quote": "alpha", "read_id": foreign},
                {"quote": "alpha"},
            ],
        )
    assert [c.result for c in f.citations] == ["cross_invocation", "unknown_read", "mismatch"]


def test_multiple_quotes_and_offsets_beyond_500(tmp_path):
    gw = _gateway(tmp_path)
    body = "x" * 900 + "\nsession=S42 recipient=backup.example\n" + "y" * 50
    (_ev(gw) / "big.log").write_text(body)
    with gw.invocation("log"):
        rid = _read(gw, _ev(gw) / "big.log")
        start = body.index("session=S42")
        f = _record(
            gw,
            "late",
            [
                {"quote": "session=S42"},
                {
                    "quote": "recipient=backup.example",
                    "read_id": rid,
                    "start": start + 12,
                    "end": start + 36,
                },
            ],
        )
    assert all(c.verified for c in f.citations)
    assert f.citations[0].start == start > 500
    logged = gw.case.audit_dir.joinpath("tool-calls.jsonl").read_text()
    assert "session=S42" not in [json.loads(x).get("outcome") for x in logged.splitlines()]


def test_eviction_oversize_and_cleanup(tmp_path):
    gw = _gateway(tmp_path)
    pilot = gw.context.pilot
    assert pilot is not None
    for name, size in (("a", 60), ("b", 60), ("huge", 300)):
        (_ev(gw) / name).write_text(f"<{name}>" + "." * size)
    with gw.invocation("disk") as cache:
        assert cache is not None
        cache.limit_bytes = 100
        rid_a = _read(gw, _ev(gw) / "a")
        _read(gw, _ev(gw) / "b")  # evicts a (oldest whole read first)
        rid_huge = _read(gw, _ev(gw) / "huge")  # skipped as oversized
        f = _record(
            gw,
            "e",
            [
                {"quote": "<a>", "read_id": rid_a},
                {"quote": "<huge>", "read_id": rid_huge},
                {"quote": "<a>"},
                {"quote": "<b>"},
            ],
        )
        assert cache.evictions == 1 and cache.peak_bytes <= 100
    assert [c.result for c in f.citations] == [
        "evicted",
        "oversized",
        "not_found_after_eviction",
        "verified",
    ]
    assert cache.closed and cache.bytes == 0
    assert pilot.losses_by_cause() == {"evicted": 1, "oversized": 1, "not_found_after_eviction": 1}


def test_cache_released_on_cancellation(tmp_path):
    gw = _gateway(tmp_path)
    (_ev(gw) / "a").write_text("alpha")
    holder = {}
    with pytest.raises(KeyboardInterrupt), gw.invocation("disk") as cache:
        holder["cache"] = cache
        _read(gw, _ev(gw) / "a")
        raise KeyboardInterrupt
    assert holder["cache"].closed and not holder["cache"].reads()
    assert gw.context.invocation is None


def test_read_reference_is_separate_metadata(tmp_path):
    gw = _gateway(tmp_path)
    (_ev(gw) / "a").write_text("alpha")
    with gw.invocation("disk"):
        out = gw.dispatch("read_evidence_file", {"path": str(_ev(gw) / "a"), "hypothesis": H})
        ref = gw.read_reference()
    assert out == "alpha"
    assert ref and gw.context.last_read and gw.context.last_read[0] in ref


def test_call_budget_counts_failures_and_stops_before_next(tmp_path):
    gw = _gateway(tmp_path)
    with gw.invocation("log", call_budget=3):
        a = gw.dispatch("read_evidence_file", {"path": "/etc/shadow", "hypothesis": H})
        b = gw.dispatch("read_evidence_file", {"path": str(_ev(gw) / "nope"), "hypothesis": H})
        c = gw.dispatch("list_directory", {"path": str(_ev(gw)), "hypothesis": H})
        d = gw.dispatch("list_directory", {"path": str(_ev(gw)), "hypothesis": H})
    assert is_blocked(a) and not is_budget_exhausted(b) and not is_budget_exhausted(c)
    assert is_budget_exhausted(d)
    decisions = [
        json.loads(x)["decision"]
        for x in gw.case.audit_dir.joinpath("tool-calls.jsonl").open()
        if '"tool_call"' in x
    ]
    assert decisions[-1] == "budget_exhausted"


def test_blocked_attempt_after_budget_still_reaches_spoliation_log(tmp_path):
    gw = _gateway(tmp_path)
    with gw.invocation("log", call_budget=1):
        gw.dispatch("list_directory", {"path": str(_ev(gw)), "hypothesis": H})
        out = gw.dispatch("bash_readonly", {"command": f"rm -rf {_ev(gw)}", "hypothesis": H})
        spent = gw.dispatch("list_directory", {"path": str(_ev(gw)), "hypothesis": H})
    assert is_blocked(out) and is_budget_exhausted(spent)
    spol = gw.case.audit_dir / "spoliation-attempts.jsonl"
    assert spol.exists() and "rm -rf" in spol.read_text()
    assert _ev(gw).exists()


def test_zeek_and_packet_results_carry_provenance(tmp_path, monkeypatch):
    gw = _gateway(tmp_path)
    rows = [
        {"id.orig_h": "10.0.0.5", "id.resp_h": "203.0.113.9", "orig_bytes": 5000,
         "local_orig": True, "local_resp": False, "uid": "C1"},
        {"id.orig_h": "10.0.0.5", "id.resp_h": "203.0.113.9", "orig_bytes": 7000,
         "local_orig": True, "local_resp": False, "uid": "C2"},
    ]  # fmt: skip
    conn = _ev(gw) / "conn.json"
    conn.write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
    from linuxir.adapters import network

    monkeypatch.setattr(
        network,
        "run_binary",
        lambda *a, **k: {
            "available": True,
            "returncode": 0,
            "stdout": "7\t10.0.0.5\t203.0.113.9\t900\n",
        },
    )
    with gw.invocation("network"):
        gw.dispatch("zeek_conn_summary", {"hypothesis": H})
        zeek_read = gw.context.last_read
        gw.dispatch("network_detect_exfil", {"pcap": str(_ev(gw) / "c.pcap"), "hypothesis": H})
        pcap_read = gw.context.last_read
        f = _record(gw, "z", [{"quote": "203.0.113.9: 12,000 bytes out over 2 flow(s)"}])
    assert zeek_read and pcap_read
    zres, pres = zeek_read[1], pcap_read[1]
    assert zres.status == "partial" and "1 unparseable" in zres.coverage  # bad line counted
    [out_rec] = [r for r in zres.records if r["direction"] == "outbound"]
    assert out_rec["locator"] == f"{conn}:1,{conn}:2" and out_rec["senders"] == "10.0.0.5"
    assert pres.records[0]["locator"].endswith("#frames=7")
    assert pres.records[0]["direction"] == "unknown"  # no internal_networks configured
    assert f.citations[0].verified and f.citations[0].tool == "zeek_conn_summary"


def test_zeek_max_lines_marks_coverage_partial(tmp_path):
    from linuxir.adapters import zeek

    row = json.dumps({"id.orig_h": "10.0.0.1", "id.resp_h": "198.51.100.1"})
    (tmp_path / "conn.json").write_text("\n".join([row] * 5))
    res = zeek.conn_result([tmp_path], max_lines=2)
    assert res.truncated and not res.complete and "truncated" in res.coverage
