"""Pilot case settings and the scoped source inventory (IMPL-0004 phase 1)."""

from __future__ import annotations

import pytest

from linuxir.agents.coordinator import Coordinator
from linuxir.agents.observations import Inventory
from linuxir.agentsdk_runtime import SubscriptionRuntime
from linuxir.audit import JSONLAuditLogger
from linuxir.citations import PilotRun
from linuxir.config import CaseConfig
from linuxir.gateway import ToolGateway
from linuxir.llm import FakeClient, text
from linuxir.tools import build_tools


def _case_file(tmp_path, extra: str = "") -> object:
    (tmp_path / "ev").mkdir(parents=True, exist_ok=True)
    path = tmp_path / "case.yaml"
    path.write_text(f"case_id: c\nevidence_scope: [ev]\nworkspace: out\n{extra}")
    return path


def test_pilot_defaults_are_off(tmp_path):
    case = CaseConfig.from_yaml(_case_file(tmp_path))
    assert case.pilot_mode is None
    assert not case.transfer_assessment and not case.transfer_followup
    assert case.transfer_authority_sources == ()


@pytest.mark.parametrize(
    "extra",
    [
        "transfer_followup: true\n",  # follow-up without assessment
        "transfer_assessment: false\ntransfer_followup: true\n",
        "transfer_assessment: 'true'\n",  # strings are not booleans
        "transfer_assessment: 1\n",
        "transfer_followup: yes please\n",
        "transfer_authority_sources: ./ev/approvals.log\n",  # not a list
        "transfer_authority_sources: ['']\n",
        "transfer_authority_sources: [../elsewhere/approvals.log]\n",  # outside scope
    ],
)
def test_invalid_pilot_settings(tmp_path, extra):
    with pytest.raises(ValueError):
        CaseConfig.from_yaml(_case_file(tmp_path, extra))


def test_authority_symlink_out_of_scope_rejected(tmp_path):
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "approvals.log").symlink_to(tmp_path / "case.yaml")
    with pytest.raises(ValueError, match="outside evidence scope"):
        CaseConfig.from_yaml(
            _case_file(
                tmp_path,
                "transfer_assessment: true\ntransfer_authority_sources: [ev/approvals.log]\n",
            )  # fmt: skip
        )


def test_valid_modes_and_resolution(tmp_path):
    case = CaseConfig.from_yaml(
        _case_file(
            tmp_path,
            "transfer_assessment: true\ntransfer_followup: true\n"
            "transfer_authority_sources: [ev/approvals.log]\n",
        )
    )
    assert case.pilot_mode == "followup"
    assert case.transfer_authority_sources == ((tmp_path / "ev" / "approvals.log").resolve(),)
    only = CaseConfig.from_yaml(_case_file(tmp_path / "x", "transfer_assessment: true\n"))
    assert only.pilot_mode == "assessment"


def test_direct_construction_validates():
    with pytest.raises(ValueError):
        CaseConfig(case_id="c", evidence_scope=(), workspace=None, transfer_followup=True)  # type: ignore[arg-type]


def test_both_runtime_entry_points_honour_settings(tmp_path):
    client = FakeClient(lambda kw: text("done"))
    legacy = CaseConfig.from_yaml(_case_file(tmp_path / "a"))
    assert Coordinator(legacy, client).pilot is None
    assert SubscriptionRuntime(legacy).pilot is None
    assert SubscriptionRuntime(legacy).gateway.context.pilot is None
    pilot = CaseConfig.from_yaml(_case_file(tmp_path / "b", "transfer_assessment: true\n"))
    coord = Coordinator(pilot, client)
    sdk = SubscriptionRuntime(pilot)
    assert coord.pilot is not None and coord.pilot.mode == "assessment"
    assert sdk.pilot is not None and sdk.gateway.context.pilot is sdk.pilot


# -- inventory ------------------------------------------------------------------------


def _pilot_gateway(tmp_path, authority=()):
    ev = (tmp_path / "ev").resolve()
    ev.mkdir(exist_ok=True)
    case = CaseConfig(
        case_id="inv",
        evidence_scope=(ev,),
        workspace=tmp_path / "out",
        transfer_assessment=True,
        transfer_followup=True,
        transfer_authority_sources=tuple(ev / a for a in authority),
    )
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())
    gw.attach_pilot(PilotRun(mode="followup"))
    return gw, ev


def test_inventory_ids_kinds_and_missing_authority(tmp_path):
    gw, ev = _pilot_gateway(tmp_path, authority=("approvals.log",))
    (ev / "var").mkdir()
    (ev / "var" / "backup-job.log").write_text("job=J7")
    (ev / "manifest.txt").write_text("a")
    inv = Inventory(gw.case.evidence_scope, gw.case.transfer_authority_sources)
    with gw.invocation("inventory"):
        used = inv.discover(gw, agent="inventory", budget=8)
    assert used == 2  # root + var; files are never listed
    kinds = {s.locator.removeprefix(str(ev)): (s.id, s.kind) for s in inv.sources}
    assert kinds[""] == ("S1", "directory")
    assert kinds["/approvals.log"] == ("S2", "authority_record")
    assert kinds["/manifest.txt"][1] == "manifest"
    assert kinds["/var/backup-job.log"][1] == "job_log"
    auth = inv.by_locator(str(ev / "approvals.log"))
    assert auth and auth.availability == "missing"  # absent from a complete listing
    # IDs are reused per location within the run.
    assert inv._add(str(ev / "manifest.txt"), "other").id == kinds["/manifest.txt"][0]
    assert all("locator" not in v and "path" not in v for v in inv.planner_view())


def test_truncated_listing_leaves_coverage_unknown(tmp_path, monkeypatch):
    from linuxir.adapters import disk

    gw, ev = _pilot_gateway(tmp_path, authority=("approvals.log",))
    for i in range(5):
        (ev / f"f{i}").write_text("x")
    monkeypatch.setattr(disk, "MAX_DIR_ENTRIES", 2)
    monkeypatch.setattr(
        disk, "directory_result", lambda p, max_entries=2, _f=disk.directory_result: _f(p, 2)
    )
    inv = Inventory(gw.case.evidence_scope, gw.case.transfer_authority_sources)
    with gw.invocation("inventory"):
        inv.discover(gw, agent="inventory", budget=8)
    root = inv.sources[0]
    assert root.listing == "partial" and root.examination == "partial"
    auth = inv.by_locator(str(ev / "approvals.log"))
    assert auth and auth.availability == "unknown"  # cannot prove absence
    assert inv.eligible_for_read(root.id)  # a partial root may support a scoped listing


def test_symlink_listed_not_followed_and_blocked(tmp_path):
    gw, ev = _pilot_gateway(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("s")
    (ev / "link").symlink_to(outside)
    inv = Inventory(gw.case.evidence_scope)
    with gw.invocation("inventory"):
        used = inv.discover(gw, agent="inventory", budget=8)
    link = inv.by_locator(str(ev / "link"))
    assert used == 1 and link and link.availability == "unknown"
    assert inv.by_locator(str(outside / "secret")) is None


def test_discovery_respects_budget_and_records_blocks(tmp_path):
    gw, ev = _pilot_gateway(tmp_path)
    for d in ("a", "b", "c"):
        (ev / d).mkdir()
    inv = Inventory(gw.case.evidence_scope)
    with gw.invocation("inventory", call_budget=2):
        used = inv.discover(gw, agent="inventory", budget=8)
    assert used == 3 and len(inv.calls) == 3
    pending = [s for s in inv.sources if s.kind == "directory" and s.listing != "complete"]
    assert pending and all(s.availability == "unknown" for s in pending if s.reason)


def test_missing_root_is_unknown_not_missing(tmp_path):
    gw, ev = _pilot_gateway(tmp_path)
    ev.rmdir()
    inv = Inventory(gw.case.evidence_scope)
    with gw.invocation("inventory"):
        inv.discover(gw, agent="inventory", budget=8)
    assert inv.sources[0].availability == "unknown"
