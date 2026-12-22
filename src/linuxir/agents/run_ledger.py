"""Case-local pilot checkpoints. Only fresh, exclusive run directories accept writes."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import threading
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..audit import JSONLAuditLogger

if TYPE_CHECKING:
    from .transfers import Assignment

ALLOWANCE = 1
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

# -- persistence ----------------------------------------------------------------------

TRANSITIONS: dict[str, set[str]] = {
    "collecting": {"auditing"},
    "auditing": {"assessing"},
    "assessing": {"planning", "reporting"},
    "planning": {"reserved", "reporting"},
    "reserved": {"collecting_followup"},
    "collecting_followup": {"auditing_followup"},
    "auditing_followup": {"assessing"},
    "reporting": {"closed"},
}


class PersistenceError(RuntimeError):
    """A transition could not be made durable; scheduling must stop."""


class RunLedger:
    """Durable state for one run: exclusive lock, atomic checkpoint, de-duplicated events."""

    def __init__(self, workspace: Path, run_id: str, mode: str) -> None:
        if not run_id or run_id in {".", ".."} or Path(run_id).name != run_id:
            raise PersistenceError("invalid run ID")
        self._dir_fd: int | None = None
        self.dir = Path(workspace) / "runs" / run_id
        self.run_id = run_id
        self.mode = mode
        self.state = "collecting"
        self.seq = 0
        self.allowance = ALLOWANCE
        self.planning_used = False
        self.reservation: dict[str, Any] | None = None
        self._lock = threading.Lock()
        self._fh: Any = None

    # The single coordinator writer holds an exclusive advisory lock for the run.
    def acquire(self) -> None:
        try:
            self.dir.parent.mkdir(parents=True, exist_ok=True)
            parent = os.open(self.dir.parent, _DIR_FLAGS)
            try:
                os.mkdir(self.run_id, 0o700, dir_fd=parent)
                self._dir_fd = os.open(self.run_id, _DIR_FLAGS, dir_fd=parent)
            finally:
                os.close(parent)
            self._fh = self._create("run.lock")
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._events = self._create("events.jsonl")
            self._write("collecting", "run_started", {})
        except (OSError, PersistenceError) as exc:
            self.release()
            raise PersistenceError(f"run {self.run_id} locked or unavailable: {exc}") from exc

    def _create(self, name: str):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=self._dir_fd)
        return os.fdopen(fd, "w", encoding="utf-8")

    def release(self) -> None:
        if getattr(self, "_events", None):
            self._events.close()
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None

    def _checkpoint(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "state": self.state,
            "seq": self.seq,
            "allowance": self.allowance,
            "planning_used": self.planning_used,
            "reservation": self.reservation,
        }

    def _write(self, state: str, event: str, data: dict[str, Any]) -> None:
        if self._fh is None:
            raise PersistenceError("ledger lock not held")
        seq = self.seq + 1
        record = {"run_id": self.run_id, "seq": seq, "event": event, "state": state, **data}
        prev = (self.state, self.seq)
        self.state, self.seq = state, seq
        cp = self._checkpoint()
        cp["remaining_allowance"] = self.allowance
        tmp = "checkpoint.tmp"
        try:
            with self._create(tmp) as fh:
                fh.write(json.dumps(cp, default=str))
                fh.flush()
                os.fsync(fh.fileno())
            self._events.write(json.dumps(record, default=str) + "\n")
            self._events.flush()
            os.replace(tmp, "checkpoint.json", src_dir_fd=self._dir_fd, dst_dir_fd=self._dir_fd)
        except OSError as exc:
            self.state, self.seq = prev
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=self._dir_fd)
            raise PersistenceError(f"could not persist {event}: {exc}") from exc

    def transition(self, state: str, event: str, **data: Any) -> None:
        with self._lock:
            if state not in TRANSITIONS.get(self.state, set()):
                raise PersistenceError(f"illegal transition {self.state} -> {state}")
            self._write(state, event, {"remaining_allowance": self.allowance, **data})

    def mark_planning_used(self) -> None:
        """Persist that the single planning request is spent *before* making it."""
        with self._lock:
            if self.planning_used:
                raise PersistenceError("planning already used in this run")
            self.planning_used = True
            try:
                self._write(self.state, "planning_used", {"remaining_allowance": self.allowance})
            except PersistenceError:
                self.planning_used = False
                raise

    def reserve(self, assignment: Assignment) -> bool:
        """Persist the reservation and consume the allowance together, before dispatch."""
        with self._lock:
            if self.allowance <= 0 or self.state != "planning":
                return False
            self.allowance -= 1
            self.reservation = asdict(assignment)
            try:
                self._write(
                    "reserved",
                    "assignment_reserved",
                    {"transfer_id": assignment.transfer_id, "remaining_allowance": self.allowance},
                )
            except PersistenceError:
                self.allowance += 1
                self.reservation = None
                raise
            return True


def read_events(run_dir: Path) -> list[dict[str, Any]]:
    """Events de-duplicated by (run_id, seq); unparseable lines are skipped."""
    seen: dict[tuple[str, int], dict[str, Any]] = {}
    path = run_dir / "events.jsonl"
    if not path.exists():
        return []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        seen.setdefault((rec.get("run_id"), rec.get("seq")), rec)
    return sorted(seen.values(), key=lambda r: r.get("seq", 0))


def detect_interrupted(workspace: Path, audit: JSONLAuditLogger | None = None) -> list[dict]:
    """Report unfinished runs under their lock. Never redispatches; preserves allowances."""
    found = []
    runs = Path(workspace) / "runs"
    if runs.is_symlink() or not runs.is_dir():
        return found
    for run_dir in sorted(p for p in runs.iterdir() if not p.is_symlink() and p.is_dir()):
        lock = run_dir / "run.lock"
        try:
            fh = os.fdopen(os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r")
        except OSError:
            found.append(
                {
                    "run_id": run_dir.name,
                    "state": "uncertain",
                    "reason": "missing or unsafe run lock",
                }
            )
            continue
        try:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue  # an active writer holds it
            report: dict[str, Any] = {"run_id": run_dir.name}
            try:
                fd = os.open(
                    run_dir / "checkpoint.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
                with os.fdopen(fd, encoding="utf-8") as stream:
                    cp = json.load(stream)
                if not isinstance(cp, dict) or "state" not in cp:
                    raise ValueError("checkpoint missing state")
            except (OSError, ValueError) as exc:
                report.update(state="uncertain", reason=f"corrupt or missing checkpoint: {exc}")
                found.append(report)
            else:
                if cp["state"] != "closed":
                    report.update(
                        state=cp["state"],
                        remaining_allowance=cp.get("allowance"),
                        reservation=cp.get("reservation"),
                        reason="interrupted; left for analyst review",
                    )
                    if cp["state"] in ("reserved", "collecting_followup"):
                        report["reason"] = "dispatch with uncertain completion; requires review"
                    found.append(report)
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()
    if audit is not None:
        for r in found:
            audit.log_event(kind="interrupted_run_detected", **r)
    return found
