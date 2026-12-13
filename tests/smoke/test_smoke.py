"""Smoke tests: the package imports, the CLI starts, the web app answers, the guard holds."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import linuxir
from linuxir.guardrails.constraints import ConstraintEnforcer, SpoliationViolation


def test_package_imports_and_has_version() -> None:
    assert isinstance(linuxir.__version__, str)
    assert linuxir.__version__


def test_cli_help_exits_zero() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "linuxir.cli", "--help"],
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, proc.stderr
    assert "analyze" in proc.stdout


def test_cli_main_help_in_process(capsys: pytest.CaptureFixture[str]) -> None:
    from linuxir.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["analyze", "--help"])
    assert exc.value.code == 0
    assert "--offline" in capsys.readouterr().out


def test_web_app_starts_and_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from linuxir.web import server

    monkeypatch.setenv("CASE_DIR", str(tmp_path))
    # /healthz probes Obsidian when a .env configures it; keep smoke offline.
    monkeypatch.setattr(server.ObsidianServer, "reachable", lambda self: False)
    client = TestClient(server.create_app())
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_spoliation_guard_blocks_a_write(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    enforcer = ConstraintEnforcer((evidence,), (tmp_path / "ws",))
    with pytest.raises(SpoliationViolation):
        enforcer.check(
            "bash_readonly",
            {"command": f"rm -rf {evidence}/var/log"},
            is_registered=True,
            command_params=("command",),
        )
