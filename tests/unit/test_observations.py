"""Field extraction, proposed-value checks and citation-loss measurement (phase 1)."""

from __future__ import annotations

from linuxir.agents.observations import (
    check_proposed_fields,
    extract_observations,
    parse_span,
    settle_proposed_fields,
    to_utc,
)
from linuxir.citations import CachedRead, InvocationCache, PilotRun, verify_quote
from linuxir.findings import Citation, Finding


def _cit(cid: str, quote: str, verified: bool = True) -> Citation:
    return Citation(id=cid, quote=quote, verified=verified, read_id="r", locator="/ev/x")


def _finding(*cits: Citation, **kw) -> Finding:
    return Finding(
        id="f",
        title="t",
        description="d",
        tool_call_id="sub-1",
        citations=list(cits),
        audited=True,
        confirmed=True,
        **kw,
    )


def test_parse_all_transfer_fields_with_citations():
    quote = (
        "2026-12-18T02:00:05+01:00 host=web01 user=svc job=J7 run=J7-20261218 "
        "session=S9 object=/srv/db.tar recipient=backup.example status=completed"
    )
    [obs] = extract_observations(_finding(_cit("C1", quote)))
    got = {f.name: (f.value, f.state, f.citation_ids) for f in obs.fields}
    assert got["timestamp"] == ("2026-12-18T01:00:05Z", "verified", ["C1"])
    assert got["host"][0] == "web01" and got["account"][0] == "svc"
    assert got["job"][0] == "J7" and got["execution"][0] == "J7-20261218"
    assert got["session"][0] == "S9" and got["object"][0] == "/srv/db.tar"
    assert got["recipient"][0] == "backup.example" and got["status"][0] == "completed"
    assert obs.finding_id == "sub-1" and obs.citation_ids == ["C1"]


def test_missing_time_zone_stays_unresolved():
    assert to_utc("2026-12-18 02:00:05 job=J7") == (None, "2026-12-18 02:00:05")
    [obs] = extract_observations(_finding(_cit("C1", "2026-12-18 02:00:05 job=J7")))
    ts = [f for f in obs.fields if f.name == "timestamp"]
    assert ts and ts[0].state == "unknown" and ts[0].original == "2026-12-18 02:00:05"
    assert obs.value("timestamp") is None


def test_separate_citations_stay_separate_observations():
    # Each cited line is its own observation; transfer grouping downstream decides
    # whether the records describe the same occurrence.
    obs = extract_observations(
        _finding(_cit("C1", "recipient=a.example"), _cit("C2", "recipient=b.example"))
    )
    assert [o.value("recipient") for o in obs] == ["a.example", "b.example"]
    assert all(o.values("recipient", state="conflicting") == set() for o in obs)


def test_unverified_citations_contribute_nothing():
    assert extract_observations(_finding(_cit("C1", "job=J7", verified=False))) == []


def test_packet_row_fields():
    out = parse_span("  outbound 203.0.113.9: 12,000 bytes   [LARGE]")
    assert ("direction", "outbound") in [(n, v) for n, v, *_ in out]
    assert ("recipient", "203.0.113.9") in [(n, v) for n, v, *_ in out]
    assert ("bytes", "12000") in [(n, v) for n, v, *_ in out]


def test_proposed_values_checked_against_spans():
    cits = [
        _cit("C1", "src=10.0.0.5 dst=203.0.113.9 bytes=900"),
        _cit("C2", "fabricated", verified=False),
    ]
    out = check_proposed_fields(
        [
            {"name": "recipient", "value": "10.0.0.5", "citations": [0]},  # wrong role
            {"name": "sender", "value": "203.0.113.9", "citations": [0]},  # wrong role
            {"name": "recipient", "value": "203.0.113.9", "citations": [0]},
            {"name": "sender", "value": "10.0.0.5", "citations": [0]},
            {"name": "recipient", "value": "198.51.100.7", "citations": [0]},  # absent
            {"name": "account", "value": "fabricated", "citations": [1]},  # unverified
            {"name": "colour", "value": "red", "citations": [0]},  # unsupported field
            {"name": "host", "value": "web01", "citations": [9]},  # unknown index
        ],
        cits,
    )
    assert [p.state for p in out] == [
        "rejected",
        "rejected",
        "candidate",
        "candidate",
        "rejected",
        "rejected",
        "rejected",
        "rejected",
    ]
    assert "assigns recipient=203.0.113.9" in out[0].reason


def test_candidates_settle_on_audit_outcome():
    cit = _cit("C1", "approval granted to svc")
    [pf] = check_proposed_fields([{"name": "account", "value": "svc", "citations": [0]}], [cit])
    ok = _finding(cit, proposed_fields=[pf])
    settle_proposed_fields(ok)
    assert ok.proposed_fields[0].state == "verified"
    [obs] = extract_observations(ok)
    assert any(f.method == "model_candidate" and f.value == "svc" for f in obs.fields)
    [pf2] = check_proposed_fields([{"name": "account", "value": "svc", "citations": [0]}], [cit])
    bad = _finding(cit, proposed_fields=[pf2])
    bad.confirmed = False
    settle_proposed_fields(bad)
    assert bad.proposed_fields[0].state == "rejected"


def _read(cache: InvocationCache, rid: str, text: str) -> None:
    cache.add(CachedRead(rid, cache.run_id, cache.invocation_id, "t", f"/ev/{rid}", text, True))


def test_measure_citation_losses_by_cause():
    """Measurement recorded in IMPL-0004: losses are counted apart from mismatches."""
    run = PilotRun(mode="assessment")
    cache = run.new_invocation("network")
    zeek = "\n".join(
        f"  198.51.100.{i % 250}: {i:,} bytes out over 1 flow(s)" for i in range(60_000)
    )
    auth = "\n".join(
        f"Dec 18 02:{i % 60:02d}:00 sshd[{i}]: Accepted password for u{i}" for i in range(80_000)
    )
    _read(cache, "zeek", zeek)  # ~2.6 MB large Zeek summary
    _read(cache, "auth", auth)  # ~4.6 MB long auth log
    _read(cache, "late", "delayed: job=J7 status=completed")  # cited after later reads
    _read(cache, "filler", "x" * (3 * 1024 * 1024))  # pushes the zeek read out
    _read(cache, "huge", "y" * (9 * 1024 * 1024))  # single oversized result
    cases = {
        "zeek": ("198.51.100.7: 7 bytes out", "zeek"),
        "auth": ("Accepted password for u79999", "auth"),
        "delayed": ("job=J7 status=completed", None),
        "huge": ("yyyy", "huge"),
        "mismatch": ("job=J8", None),
    }
    results = {
        k: verify_quote(cache, run, citation_id=k, quote=q, read_id=r).result
        for k, (q, r) in cases.items()
    }
    assert results == {
        "zeek": "evicted",
        "auth": "verified",
        "delayed": "verified",
        "huge": "oversized",
        "mismatch": "not_found_after_eviction",
    }
    assert cache.peak_bytes <= 8 * 1024 * 1024 and cache.evictions == 1
    run.end_invocation(cache)
    assert run.losses_by_cause() == {"evicted": 1, "oversized": 1, "not_found_after_eviction": 1}
    assert run.peak_cache_bytes <= 8 * 1024 * 1024 and run.evictions == 1 and run.oversized == 1
