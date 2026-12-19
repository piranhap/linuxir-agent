"""Evidence source and traffic direction across the case and gateway boundary."""

import json

import pytest

from linuxir.adapters import disk, network
from linuxir.audit import JSONLAuditLogger
from linuxir.config import CaseConfig
from linuxir.gateway import ToolGateway, is_blocked
from linuxir.tools import build_tools


@pytest.fixture
def gateway(tmp_path):
    (tmp_path / "ev").mkdir()
    case_file = tmp_path / "case.yaml"
    case_file.write_text(
        "case_id: test\nevidence_scope: [ev]\nworkspace: out\ninternal_networks: [10.0.0.0/8]\n"
    )
    case = CaseConfig.from_yaml(case_file)
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())
    return gw


def test_gateway_uses_case_networks(gateway, monkeypatch):
    rows = (
        "10.0.0.1\t192.0.2.1\t300\n"
        "192.0.2.1\t10.0.0.1\t200\n"
        "10.0.0.2\t10.0.0.1\t100\n"
        "\t10.0.0.1\t40\n"
    )
    monkeypatch.setattr(network, "run_binary", lambda *a, **kw: {"available": True, "stdout": rows})
    capture = gateway.case.evidence_scope[0] / "test.pcap"
    output = gateway.dispatch("network_detect_exfil", {"pcap": str(capture)})
    assert "outbound 192.0.2.1: 300 bytes" in output
    assert "inbound 10.0.0.1: 200 bytes" in output
    assert "internal 10.0.0.1: 100 bytes" in output
    assert "unknown 10.0.0.1: 40 bytes" in output


def test_gateway_conflicting_zeek_locality(gateway):
    row = {
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
        "local_orig": True,
        "local_resp": False,
    }
    (gateway.case.evidence_scope[0] / "conn.json").write_text(json.dumps(row))
    assert "unknown direction: 1" in gateway.dispatch("zeek_conn_summary", {})


def test_read_metadata_excludes_diagnostics_and_clears_on_block(gateway, tmp_path):
    path = gateway.case.evidence_scope[0] / "note"
    path.write_text("[not found] literal evidence")
    assert gateway.dispatch("read_evidence_file", {"path": str(path)}).startswith("[not found]")
    _, result = gateway.context.last_read
    assert result.status == "success"
    assert result.evidence_text == "[not found] literal evidence"
    gateway.dispatch("read_evidence_file", {"path": str(path.parent / "missing")})
    _, missing = gateway.context.last_read
    assert missing.status == "unavailable" and not missing.evidence_text
    assert is_blocked(gateway.dispatch("read_evidence_file", {"path": str(tmp_path)}))
    assert gateway.context.last_read is None


def test_directory_does_not_follow_child_links(gateway, tmp_path):
    root = gateway.case.evidence_scope[0]
    (root / "link").symlink_to(tmp_path)
    gateway.dispatch("list_directory", {"path": str(root)})
    _, result = gateway.context.last_read
    assert result.evidence_text.startswith("l ")
    assert is_blocked(gateway.dispatch("list_directory", {"path": str(root / "link")}))


def test_truncation_diagnostic_is_separate(tmp_path):
    path = tmp_path / "sample"
    path.write_text("evidence")
    result = disk.read_result(path, max_bytes=4)
    assert result.status == "partial" and result.truncated
    assert result.evidence_text == "evid"
    assert "truncated" in result.diagnostics


@pytest.mark.parametrize("value", ["10.0.0.0/8", "[10.0.0.1/8]", "[true]"])
def test_invalid_case_network(tmp_path, value):
    path = tmp_path / "bad.yaml"
    path.write_text(
        f"case_id: bad\nevidence_scope: [ev]\nworkspace: out\ninternal_networks: {value}\n"
    )
    with pytest.raises(ValueError):
        CaseConfig.from_yaml(path)
