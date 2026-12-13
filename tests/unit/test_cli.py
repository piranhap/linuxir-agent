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


def test_configure_logging_levels_touch_only_the_package_logger():
    root_handlers = list(logging.getLogger().handlers)
    pkg = logging.getLogger("linuxir")
    cli.configure_logging(0)
    assert pkg.level == logging.WARNING
    cli.configure_logging(2)
    assert pkg.level == logging.DEBUG
    cli.configure_logging(0, "error")
    assert pkg.level == logging.ERROR
    assert logging.getLogger().handlers == root_handlers  # pytest's handlers survive
    assert sum(1 for h in pkg.handlers if getattr(h, cli._HANDLER_MARK, False)) == 1


def test_chat_loop_survives_input_errors_before_any_question(tmp_path, monkeypatch, capsys):
    report = tmp_path / "report.md"
    report.write_text("# Report\n")
    events = iter([UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"), "exit"])

    def fake_input(prompt=""):
        item = next(events)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr("builtins.input", fake_input)
    cli._chat_loop(report, argparse.Namespace(offline=False, auth="api", model=None))
    assert "error: UnicodeDecodeError" in capsys.readouterr().out


def test_spoliation_test_restores_gateway_log_level(monkeypatch):
    gateway_log = logging.getLogger("linuxir.gateway")
    gateway_log.setLevel(logging.NOTSET)
    monkeypatch.setattr(cli, "configure_logging", lambda *a, **k: None)
    assert cli.main(["spoliation-test"]) == 0
    assert gateway_log.level == logging.NOTSET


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
