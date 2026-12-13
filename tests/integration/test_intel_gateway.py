"""Threat-intel tools dispatched through the gateway (local-first, no network)."""

from __future__ import annotations

from linuxir.audit import JSONLAuditLogger
from linuxir.config import CaseConfig
from linuxir.gateway import ToolGateway
from linuxir.tools import build_tools


def test_intel_tools_dispatch_through_gateway(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    case = CaseConfig(case_id="i", evidence_scope=(ev.resolve(),), workspace=tmp_path / "ws")
    case.ensure_workspace()
    gw = ToolGateway(case, JSONLAuditLogger(case.audit_dir))
    gw.register_all(build_tools())

    assert "MALICIOUS" in gw.dispatch("intel_lookup_ip", {"ip": "185.220.101.47"})
    assert "INTERNAL" in gw.dispatch("intel_lookup_ip", {"ip": "10.0.0.5"})
    assert "domain" in gw.dispatch("intel_lookup_domain", {"domain": "google.com"})
