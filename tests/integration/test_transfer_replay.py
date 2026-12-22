"""Scripted pilot replay through the Messages runtime (IMPL-0004 phases 2 and 3)."""

from __future__ import annotations

import json

import pytest

from linuxir.pilot_replay import VARIANTS, run_messages, scenario_library

SCENARIOS = {s.name: s for s in scenario_library()}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_conditional_followup_expected_outcomes(tmp_path, name):
    sc = SCENARIOS[name]
    row = run_messages(sc, tmp_path, "conditional")
    assert row["outcomes"] == sc.labels, row
    assert row["false_confirmations"] == 0 and row["missed_disclosures"] == 0
    assert row["assignments"] == (1 if sc.expect_assignment else 0), row
    assert row["planning_requests"] == (1 if row["stop"] != "resolved" else 0) or not sc.labels
    assert row["followup_calls"] <= 8


def test_approved_backup_needs_the_followup(tmp_path):
    sc = SCENARIOS["approved_backup"]
    only = run_messages(sc, tmp_path / "a", "assessment")
    assert only["outcomes"] == {"C1": "inconclusive"}, only
    assert only["assignments"] == 0 and only["planning_requests"] == 0
    assert only["inventory_calls"] == 0  # assessment alone issues zero extra requests
    full = run_messages(sc, tmp_path / "b", "conditional")
    assert full["outcomes"] == {"C1": "authorized"}, full
    assert full["inventory_calls"] >= 1 and full["followup_calls"] >= 2  # read + finding
    assert "Was the transfer completed?" not in full["q10"]


def test_removing_the_approval_leaves_authorization_unknown(tmp_path):
    row = run_messages(SCENARIOS["unknown_recipient"], tmp_path, "conditional")
    assert row["outcomes"] == {"C1": "inconclusive"} and row["assignments"] == 1
    assert "approved" in row["q10"].lower()  # the open question is reported


def test_incomplete_capture_reports_gap(tmp_path):
    row = run_messages(SCENARIOS["incomplete_capture"], tmp_path, "conditional")
    assert row["stop"] == "unavailable" and row["assignments"] == 0, row


def test_evaluation_matrix(tmp_path):
    """Every scenario x variant; the summary is the evidence recorded in IMPL-0004."""
    rows = [
        run_messages(sc, tmp_path / f"{sc.name}-{v}", v)
        for sc in SCENARIOS.values()
        for v in VARIANTS
    ]
    by = {(r["scenario"], r["variant"]): r for r in rows}

    def total(variant: str, key: str) -> int:
        return sum(r[key] for r in rows if r["variant"] == variant)

    summary = {
        v: {
            "correct": sum(r["correct"] for r in rows if r["variant"] == v),
            "false_confirmations": total(v, "false_confirmations"),
            "missed_disclosures": total(v, "missed_disclosures"),
            "assignments": total(v, "assignments"),
            "unresolved": total(v, "unresolved"),
            "followup_calls": total(v, "followup_calls"),
            "gateway_calls": total(v, "gateway_calls"),
        }
        for v in VARIANTS
    }
    print(json.dumps(summary, indent=1))
    for r in rows:
        print(
            f"{r['scenario']:<24} {r['variant']:<11} correct={r['correct']!s:<5} "
            f"fc={r['false_confirmations']} assign={r['assignments']} "
            f"fu_calls={r['followup_calls']} inv={r['inventory_calls']} "
            f"gw={r['gateway_calls']} stop={r['stop']} {r['elapsed_s']}s {r['outcomes']}"
        )
    n = len(SCENARIOS)
    assert summary["conditional"]["correct"] == n, summary
    assert summary["conditional"]["false_confirmations"] == 0
    assert summary["conditional"]["missed_disclosures"] == 0
    # The conditional rule skips at least one assignment the fixed lookup spends.
    assert summary["conditional"]["assignments"] < summary["fixed"]["assignments"], summary
    # The legacy reporter confirms exfiltration on known negatives (the FOR577 failure).
    assert summary["legacy"]["false_confirmations"] > 0
    assert by[("approved_backup", "legacy")]["case_level_confirmation"] is True
    # Fixed lookup never produces a false confirmation either, but spends more reads.
    assert summary["fixed"]["false_confirmations"] == 0
