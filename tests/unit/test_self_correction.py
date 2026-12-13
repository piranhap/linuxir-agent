"""Day-4 self-correction: the three recovery sequences, proven deterministically.

1. Volatility3 profile/symbol failure -> recovery (kernel banner + retry).
2. Empty persistence result -> pivot to the sibling checks.
3. Cross-artifact contradiction (memory-present / logs-absent) -> reconciliation, not discard.

Tested at three levels: the pure detector, the gateway dispatch (hint appended + logged),
and the live agent loop (the hint reaches the model on the next turn). The gateway and
loop levels live in ``tests/integration/test_self_correction_gateway.py``.
"""

from __future__ import annotations

from linuxir import selfcorrect
from linuxir.findings import Confidence, Finding

# -- 1. the pure detector ---------------------------------------------------------


def test_recovery_hint_vol3_unavailable() -> None:
    c = selfcorrect.recovery_hint(
        "memory_pslist", "[tool unavailable] volatility3 (vol/vol3) is not installed"
    )
    assert c and c.trigger == "vol3_symbol_or_unavailable"
    assert "memory_kernel_banner" in c.hint


def test_recovery_hint_vol3_symbol_failure() -> None:
    c = selfcorrect.recovery_hint(
        "memory_malfind", "Unable to validate the location of the kernel symbols"
    )
    assert c and c.trigger == "vol3_symbol_or_unavailable"


def test_recovery_hint_empty_persistence_pivot() -> None:
    c = selfcorrect.recovery_hint(
        "persistence_check_cron", "[no cron artifacts found in evidence scope]"
    )
    assert c and c.trigger == "empty_persistence_result"
    # points at the sibling checks, not itself
    assert "persistence_check_systemd" in c.hint
    assert "run the sibling checks" in c.hint


def test_recovery_hint_path_error() -> None:
    c = selfcorrect.recovery_hint("read_evidence_file", "[not found] /x/y")
    assert c and c.trigger == "path_or_tool_error"
    assert "list_directory" in c.hint


def test_recovery_hint_none_on_normal_result() -> None:
    assert selfcorrect.recovery_hint("persistence_check_cron", "=== /etc/crontab ===\n...") is None
    assert selfcorrect.recovery_hint("memory_kernel_banner", "[tool unavailable] ...") is None


# -- 3. reconciliation (sequence 3) -----------------------------------------------


def _finding(fid: str, agent: str, blob: str) -> Finding:
    f = Finding(
        id=fid,
        title=fid,
        description=blob,
        technique=None,
        confidence=Confidence.HIGH,
        evidence_refs=[],
        source_tool_output=blob,
    )
    f.agent = agent
    return f


def test_reconcile_memory_present_logs_absent() -> None:
    findings = [
        _finding("mem-conn", "memory", "established connection to 185.220.101.47"),
        _finding("disk-cron", "disk", "cron beacon to 185.220.101.47"),
    ]
    notes = selfcorrect.reconcile(findings)
    assert any("185.220.101.47" in n and "log tampering" in n for n in notes)
    assert any("not discarded" in n for n in notes)


def test_reconcile_no_note_when_logs_corroborate() -> None:
    findings = [
        _finding("mem-conn", "memory", "connection to 9.9.9.9"),
        _finding("log-evt", "log", "auth.log shows 9.9.9.9"),
    ]
    assert selfcorrect.reconcile(findings) == []
