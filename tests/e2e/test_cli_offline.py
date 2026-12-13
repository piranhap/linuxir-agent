"""End-to-end: ``linuxir analyze --offline`` through the real CLI entry point.

Runs the console entry point in a subprocess against a case equivalent to
``cases/sample-case.yaml``, with the workspace redirected to ``tmp_path`` so nothing is
written into the repository. ``--offline`` uses the scripted demo client and skips the
interactive QA loop; stdin is closed as a second guard against blocking.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest


def _tree_digest(root: Path) -> dict[str, str]:
    """Map every path under ``root`` to a digest of its type, mode and content."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        h = hashlib.sha256(f"{st.st_mode:o}".encode())
        if p.is_symlink():
            h.update(str(p.readlink()).encode())
        elif p.is_file():
            h.update(p.read_bytes())
        out[str(p.relative_to(root))] = h.hexdigest()
    return out


def _section(markdown: str, heading: str) -> str:
    """Return the body of the ``## heading`` section, up to the next ``## `` heading."""
    _, _, rest = markdown.partition(f"\n## {heading}")
    body, _, _ = rest.partition("\n## ")
    return body


@pytest.fixture(scope="module")
def offline_run(tmp_path_factory: pytest.TempPathFactory, evidence_dir: Path):
    """Run the CLI once per module; the tests below inspect the same run."""
    tmp_path = tmp_path_factory.mktemp("e2e-offline")
    workspace = tmp_path / "ws"
    case_yaml = tmp_path / "case.yaml"
    case_yaml.write_text(
        f"case_id: e2e-offline\nevidence_scope:\n  - {evidence_dir}\nworkspace: {workspace}\n"
    )
    before = _tree_digest(evidence_dir)
    proc = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter
        [sys.executable, "-m", "linuxir.cli", "analyze", "--case", str(case_yaml), "--offline"],
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
        cwd=tmp_path,
    )
    after = _tree_digest(evidence_dir)
    return proc, workspace, before, after


def test_cli_offline_exits_zero(offline_run) -> None:
    proc, _, _, _ = offline_run
    assert proc.returncode == 0, proc.stderr
    assert "Confirmed findings:" in proc.stdout
    assert "interactive QA" not in proc.stdout


def test_cli_offline_writes_report_and_audit(offline_run) -> None:
    _, workspace, _, _ = offline_run
    report = workspace / "vault" / "report.md"
    audit = workspace / "audit" / "tool-calls.jsonl"
    assert report.is_file()
    assert audit.is_file()
    kinds = [json.loads(line)["kind"] for line in audit.read_text().splitlines() if line.strip()]
    assert "tool_call" in kinds
    assert "investigation_done" in kinds


def test_cli_offline_report_excludes_hallucination(offline_run) -> None:
    proc, workspace, _, _ = offline_run
    report = (workspace / "vault" / "report.md").read_text()
    confirmed = _section(report, "Confirmed findings")
    assert "cron-persistence-backdoor" in proc.stdout
    assert "Cron persistence" in confirmed
    # The planted meterpreter claim must not survive into the confirmed findings,
    # neither in the report nor in the CLI's confirmed list; it appears only as dropped.
    assert "meterpreter" not in confirmed.lower()
    confirmed_stdout = proc.stdout.partition("Confirmed findings:")[2].partition("Output:")[0]
    assert "meterpreter" not in confirmed_stdout.lower()
    assert "meterpreter-implant" in _section(report, "Auditor-dropped findings")


def test_cli_offline_leaves_evidence_unchanged(offline_run) -> None:
    _, workspace, before, after = offline_run
    assert before, "evidence fixture tree is empty"
    assert after == before
    spoliation = workspace / "audit" / "spoliation-attempts.jsonl"
    assert not spoliation.exists() or spoliation.read_text().strip() == ""
