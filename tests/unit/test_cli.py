"""CLI behaviour that does not need a case run: logging flags and the QA chat loop."""

from __future__ import annotations

import argparse
import logging
from types import SimpleNamespace

import pytest

from linuxir import cli


@pytest.fixture()
def captured_logging(monkeypatch):
    seen: dict[str, object] = {}

    def fake_configure(verbose: int = 0, log_level: str | None = None) -> None:
        seen["verbose"] = verbose
        seen["log_level"] = log_level

    monkeypatch.setattr(cli, "configure_logging", fake_configure)
    monkeypatch.setattr(cli, "_run_serve", lambda args: 0)
    return seen


def test_verbose_flags_before_and_after_subcommand_add_up(captured_logging):
    assert cli.main(["-vv", "serve", "-v"]) == 0
    assert captured_logging["verbose"] == 3


def test_log_level_on_either_side_is_kept(captured_logging):
    cli.main(["--log-level", "debug", "serve"])
    assert captured_logging["log_level"] == "DEBUG"
    cli.main(["serve", "--log-level", "error"])
    assert captured_logging["log_level"] == "ERROR"


def test_conflicting_log_levels_are_an_error(captured_logging):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--log-level", "debug", "serve", "--log-level", "error"])
    assert exc.value.code == 2


def test_configure_logging_levels():
    cli.configure_logging(0)
    assert logging.getLogger().level == logging.WARNING
    cli.configure_logging(2)
    assert logging.getLogger().level == logging.DEBUG
    cli.configure_logging(0, "error")
    assert logging.getLogger().level == logging.ERROR


class _FlakyClient:
    """Fails once, then answers empty once, then answers."""

    def __init__(self) -> None:
        self.calls: list[list[dict]] = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append([dict(m) for m in kwargs["messages"]])
        n = len(self.calls)
        if n == 1:
            raise RuntimeError("model not found")
        if n == 2:
            return SimpleNamespace(content=[])
        return SimpleNamespace(content=[SimpleNamespace(text="the answer")])


def test_chat_loop_survives_api_errors_and_empty_answers(tmp_path, monkeypatch, capsys):
    report = tmp_path / "report.md"
    report.write_text("# Report\n")
    client = _FlakyClient()
    monkeypatch.setattr("linuxir.llm.get_client", lambda: client)
    inputs = iter(["q1", "q2", "q3", "exit"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    args = argparse.Namespace(offline=False, auth="api", model=None)
    cli._chat_loop(report, args)

    out = capsys.readouterr().out
    assert "error: RuntimeError" in out
    assert "no answer" in out
    assert "the answer" in out
    # Each request carries only the current question: failed and empty turns were dropped,
    # so the history never holds an empty assistant block.
    assert [len(c) for c in client.calls] == [1, 1, 1]
    assert client.calls[2][0]["content"][0]["text"] == "q3"


def test_chat_loop_api_default_model_is_the_runtime_default(tmp_path, monkeypatch):
    report = tmp_path / "report.md"
    report.write_text("# Report\n")
    seen: dict[str, str] = {}

    class _Client:
        def __init__(self) -> None:
            self.messages = self

        def create(self, **kwargs):
            seen["model"] = kwargs["model"]
            return SimpleNamespace(content=[SimpleNamespace(text="ok")])

    monkeypatch.setattr("linuxir.llm.get_client", _Client)
    inputs = iter(["q", "exit"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))
    cli._chat_loop(report, argparse.Namespace(offline=False, auth="api", model=None))
    assert seen["model"] == cli.MODEL_REASONING
