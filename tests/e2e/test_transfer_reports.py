"""Offline CLI transfer pilot."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path


def _digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        h.update(str(p.relative_to(root)).encode())
        if p.is_file() and not p.is_symlink():
            h.update(p.read_bytes())
    return h.hexdigest()


def test_cli_offline_with_pilot_enabled(tmp_path, evidence_dir):
    case = tmp_path / "case.yaml"
    case.write_text(
        f"case_id: e2e-pilot\nevidence_scope:\n  - {evidence_dir}\nworkspace: {tmp_path / 'ws'}\n"
        "internal_networks: [10.0.0.0/8]\ntransfer_assessment: true\ntransfer_followup: true\n"
    )
    before = _digest(evidence_dir)
    proc = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter
        [sys.executable, "-m", "linuxir.cli", "analyze", "--case", str(case), "--offline"],
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
        cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert _digest(evidence_dir) == before
    answers = next((tmp_path / "ws" / "vault").rglob("compromise-answers.md")).read_text()
    q10 = answers.split("### 10.")[1].split("### 11.")[0]
    assert "Transfer assessment (audited" in q10
    assert "data exfiltration is indicated" not in q10  # no keyword-driven answer
    runs = list((tmp_path / "ws" / "runs").glob("*/checkpoint.json"))
    assert len(runs) == 1 and '"state": "closed"' in runs[0].read_text()
