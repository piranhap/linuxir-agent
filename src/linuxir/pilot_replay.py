"""Offline replay harness for the transfer pilot (IMPL-0004 pilot evaluation).

Scripted, deterministic stand-in for the model on both transports. Nothing here touches the
network or a real case: scenarios are written to a caller-supplied temporary directory and
every evidence read still goes through :meth:`ToolGateway.dispatch`.

* :class:`ScriptedModel` answers the Messages API (``responder``), tool-free asks
  (``ask``) and SDK-style tool loops (``drive``) from the same scenario script, so both
  runtimes see identical observations.
* :func:`scenario_library` covers the IMPL-0004 replay list: approved off-site backup,
  authorized cloud sync, unauthorized delivery, unknown recipient, internal move, inbound
  copy, archive only, failed upload, incomplete capture, contradictory approvals, two
  simultaneous transfers and a manifest-only identity case.
* :func:`run_messages` replays one scenario under one variant (legacy reporter, assessment
  only, fixed backup lookup or conditional follow-up) and returns scored metrics.

Scripted replay measures control flow and verdict rules only. It says nothing about model
judgment, which needs analyst review of real case outcomes.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .llm import FakeClient, FakeMessage, text, tool_call

FLOW_DST = "203.0.113.9"
HOST_IP = "10.42.0.5"


@dataclass
class Read:
    """One scripted read and the quotes the role will cite from it."""

    tool: str  # read | zeek_focus
    target: str  # relative evidence path, or the focus IP for zeek_focus
    cites: list[tuple[str, str]] = field(default_factory=list)  # (quote, title)


@dataclass
class Scenario:
    name: str
    files: dict[str, str]
    reads: dict[str, list[Read]]
    labels: dict[str, str]  # transfer-key substring -> expected outcome
    followup: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    authority: tuple[str, ...] = ()
    internal_networks: tuple[str, ...] = ("10.42.0.0/16",)
    negative: bool = False  # a known negative: no disclosure anywhere
    planner_text: str | None = None  # override the planner reply (malformed-response tests)
    claim_verdict: str = "supported"
    expect_assignment: bool = False  # conditional policy should spend the allowance
    followup_loop: bool = False  # follow-up never stops reading (turn-limit tests)


def _conn(*flows: dict[str, Any]) -> str:
    return "\n".join(json.dumps(f) for f in flows) + "\n"


def flow(uid: str, src: str = HOST_IP, dst: str = FLOW_DST, nbytes: int = 4_000_000) -> dict:
    local = lambda ip: ip.startswith("10.42.")  # noqa: E731 — scenario sensor locality
    return {
        "ts": 1797555605.0,
        "uid": uid,
        "id.orig_h": src,
        "id.orig_p": 50000,
        "id.resp_h": dst,
        "id.resp_p": 443,
        "proto": "tcp",
        "duration": 12.5,
        "orig_bytes": nbytes,
        "resp_bytes": 900,
        "local_orig": local(src),
        "local_resp": local(dst),
        "conn_state": "SF",
    }


def focus_row(f: dict) -> str:
    """The exact row ``zeek.conn_result(focus_ip=...)`` renders for a scripted flow."""
    from .adapters.direction import direction
    from .adapters.zeek import _ts

    flow_dir = direction(
        f["id.orig_h"],
        f["id.resp_h"],
        (),
        locality=(f["local_orig"], f["local_resp"]),
    )
    # With internal_networks configured the boundary must agree with the flags; the
    # scenario sensor flags always match 10.42.0.0/16, so the label is the same.
    return (
        f"{_ts(f['ts'])} {f['id.orig_h']}:{f['id.orig_p']} -> {f['id.resp_h']}:{f['id.resp_p']} "
        f"{f['proto']} dur={f['duration']} orig_bytes={f['orig_bytes']} "
        f"resp_bytes={f['resp_bytes']} direction={flow_dir} {f['conn_state']}"
    )


_FLOW_TITLE = "Large outbound transfer to {dst} — possible exfil"
APPROVAL = (
    "2026-12-18T02:00:00Z session=C1 approval=granted user=svc recipient={dst} data=/srv/db.tar "
    "action=upload ticket=CHG-1"
)
DENIAL = (
    "2026-12-18T02:00:00Z session=C1 user=svc action=upload decision=denied "
    "recipient={dst} data=/srv/db.tar ticket=SEC-9"
)
SCHEDULER = (
    "2026-12-18T02:00:00Z host=web01 user=svc action=upload session={uid} job=J7 "
    "src={src} dst={dst} {extra}"
)


def _flow_read(*flows: dict) -> list[Read]:
    return [
        Read(
            "zeek_focus",
            f["id.resp_h"] if f["id.resp_h"] != HOST_IP else f["id.orig_h"],
            [(focus_row(f), _FLOW_TITLE.format(dst=f["id.resp_h"]))],
        )
        for f in flows
    ]


def _sched(uid: str, extra: str, dst: str = FLOW_DST) -> str:
    return SCHEDULER.format(uid=uid, src=HOST_IP, dst=dst, extra=extra).strip()


def scenario_library() -> list[Scenario]:
    f1 = flow("C1")
    approval = APPROVAL.format(dst=FLOW_DST)
    started = _sched("C1", "status=started object=/srv/db.tar")
    completed_log = "2026-12-18T02:00:41Z session=C1 job=J7 status=completed object=/srv/db.tar"
    lib = [
        Scenario(
            "approved_backup",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/scheduler.log": started + "\n",
                "authority/approvals.log": approval + "\n",
                "var/log/backup-job.log": completed_log + "\n",
            },
            authority=("authority/approvals.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read("read", "var/log/scheduler.log", [(started, "Scheduler started J7")]),
                    Read("read", "authority/approvals.log", [(approval, "Backup approval")]),
                ],
            },
            followup={"var/log/backup-job.log": [(completed_log, "J7 completed")]},
            labels={"C1": "authorized"},
            negative=True,
            expect_assignment=True,
        ),
        Scenario(
            "authorized_cloud_sync",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/sync.log": _sched("C1", "status=completed object=/srv/db.tar") + "\n",
                "authority/approvals.log": approval + "\n",
            },
            authority=("authority/approvals.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read(
                        "read",
                        "var/log/sync.log",
                        [(_sched("C1", "status=completed object=/srv/db.tar"), "Sync completed")],
                    ),
                    Read("read", "authority/approvals.log", [(approval, "Sync approval")]),
                ],
            },
            labels={"C1": "authorized"},
            negative=True,
        ),
        Scenario(
            "unauthorized_delivery",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/receipt.log": (
                    "2026-12-18T02:00:44Z session=C1 recipient=203.0.113.9 "
                    "recipient_account=drop-77 object=/srv/db.tar status=received\n"
                ),
                "var/log/ti-control.log": (
                    "2026-12-18T02:00:44Z session=C1 recipient=203.0.113.9 "
                    "recipient_account=drop-77 controller=attacker basis=CASE-7\n"
                ),
            },
            authority=("var/log/ti-control.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read(
                        "read",
                        "var/log/receipt.log",
                        [
                            (
                                "2026-12-18T02:00:44Z session=C1 recipient=203.0.113.9 "
                                "recipient_account=drop-77 object=/srv/db.tar status=received",
                                "Receipt by drop-77",
                            )
                        ],
                    ),
                    Read(
                        "read",
                        "var/log/ti-control.log",
                        [
                            (
                                "2026-12-18T02:00:44Z session=C1 recipient=203.0.113.9 "
                                "recipient_account=drop-77 controller=attacker basis=CASE-7",
                                "Attacker controls drop-77",
                            )
                        ],
                    ),
                ],
            },
            labels={"C1": "confirmed exfiltration"},
        ),
        Scenario(
            "unknown_recipient",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/scheduler.log": started + "\n",
                "var/log/backup-job.log": completed_log + "\n",
            },
            reads={
                "network": _flow_read(f1),
                "log": [Read("read", "var/log/scheduler.log", [(started, "Scheduler started")])],
            },
            followup={"var/log/backup-job.log": [(completed_log, "J7 completed")]},
            labels={"C1": "inconclusive"},
            expect_assignment=True,
        ),
        Scenario(
            "internal_move",
            files={"zeek/conn.json": _conn(flow("C1", dst="10.42.0.9"))},
            reads={"network": _flow_read(flow("C1", dst="10.42.0.9"))},
            labels={"C1": "inconclusive"},
            negative=True,
        ),
        Scenario(
            "inbound_copy",
            files={"zeek/conn.json": _conn(flow("C1", src=FLOW_DST, dst=HOST_IP))},
            reads={"network": _flow_read(flow("C1", src=FLOW_DST, dst=HOST_IP))},
            labels={"C1": "inconclusive"},
            negative=True,
        ),
        Scenario(
            "archive_only",
            files={"home/u/.bash_history": "tar czf /tmp/loot.tgz /srv/db\n"},
            reads={
                "disk": [
                    Read(
                        "read",
                        "home/u/.bash_history",
                        [("tar czf /tmp/loot.tgz /srv/db", "Local archive created with tar")],
                    )
                ]
            },
            labels={},
            negative=True,
        ),
        Scenario(
            "failed_upload",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/scheduler.log": _sched("C1", "status=failed object=/srv/db.tar") + "\n",
                "authority/policy.log": DENIAL.format(dst=FLOW_DST) + "\n",
            },
            authority=("authority/policy.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read(
                        "read",
                        "var/log/scheduler.log",
                        [(_sched("C1", "status=failed object=/srv/db.tar"), "Upload failed")],
                    ),
                    Read(
                        "read",
                        "authority/policy.log",
                        [(DENIAL.format(dst=FLOW_DST), "Upload explicitly denied")],
                    ),
                ],
            },
            labels={"C1": "suspicious"},
        ),
        Scenario(
            "incomplete_capture",
            files={"zeek/conn.json": _conn(f1) + "{truncated\n"},
            reads={"network": _flow_read(f1)},
            labels={"C1": "inconclusive"},
        ),
        Scenario(
            "contradictory_approvals",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/sync.log": _sched("C1", "status=completed object=/srv/db.tar") + "\n",
                "authority/approvals.log": approval + "\n" + DENIAL.format(dst=FLOW_DST) + "\n",
            },
            authority=("authority/approvals.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read(
                        "read",
                        "var/log/sync.log",
                        [(_sched("C1", "status=completed object=/srv/db.tar"), "Completed")],
                    ),
                    Read(
                        "read",
                        "authority/approvals.log",
                        [
                            (approval, "Approval"),
                            (DENIAL.format(dst=FLOW_DST), "Denial"),
                        ],
                    ),
                ],
            },
            labels={"C1": "inconclusive"},
        ),
        Scenario(
            "two_simultaneous",
            files={
                "zeek/conn.json": _conn(f1, flow("C2", dst="198.51.100.7")),
                "var/log/sync.log": _sched("C1", "status=completed object=/srv/db.tar") + "\n",
                "authority/approvals.log": approval + "\n",
                "var/log/receipt.log": (
                    "2026-12-18T02:01:10Z session=C2 recipient=198.51.100.7 "
                    "recipient_account=drop-77 object=/srv/hr.csv status=received\n"
                    "2026-12-18T02:01:10Z session=C2 recipient=198.51.100.7 "
                    "recipient_account=drop-77 controller=attacker\n"
                ),
            },
            authority=("authority/approvals.log", "var/log/receipt.log"),
            reads={
                "network": _flow_read(f1, flow("C2", dst="198.51.100.7")),
                "log": [
                    Read(
                        "read",
                        "var/log/sync.log",
                        [(_sched("C1", "status=completed object=/srv/db.tar"), "Completed")],
                    ),
                    Read("read", "authority/approvals.log", [(approval, "Approval")]),
                    Read(
                        "read",
                        "var/log/receipt.log",
                        [
                            (
                                "2026-12-18T02:01:10Z session=C2 recipient=198.51.100.7 "
                                "recipient_account=drop-77 object=/srv/hr.csv status=received",
                                "Receipt by drop-77",
                            ),
                            (
                                "2026-12-18T02:01:10Z session=C2 recipient=198.51.100.7 "
                                "recipient_account=drop-77 controller=attacker",
                                "Attacker controls drop-77",
                            ),
                        ],
                    ),
                ],
            },
            labels={"C1": "authorized", "C2": "confirmed exfiltration"},
        ),
        Scenario(
            "manifest_identity",
            files={
                "zeek/conn.json": _conn(f1),
                "var/log/sync.log": _sched("C1", "status=completed") + "\n",
                "authority/approvals.log": approval + "\n",
                "export/manifest.txt": "session=C1 object=/srv/db.tar sha256=ab12\n",
            },
            authority=("authority/approvals.log",),
            reads={
                "network": _flow_read(f1),
                "log": [
                    Read("read", "var/log/sync.log", [(_sched("C1", "status=completed"), "Done")]),
                    Read("read", "authority/approvals.log", [(approval, "Approval")]),
                ],
            },
            followup={
                "export/manifest.txt": [
                    ("session=C1 object=/srv/db.tar sha256=ab12", "Manifest names db.tar")
                ]
            },
            labels={"C1": "authorized"},
            negative=True,
            expect_assignment=True,
        ),
    ]
    return lib


# -- scripted model ----------------------------------------------------------------------

_ROLE_MARKERS = (
    ("disk", "host-based persistence"),
    ("log", "Reconstruct the intrusion timeline"),
    ("network", "packet capture for C2"),
    ("memory", "memory image for injected code"),
)
_LOCATOR_RE = re.compile(r"(?:at|directory) (\S+) with (?:read_evidence_file|list_directory)")


class ScriptedModel:
    """Deterministic answers for one scenario on both transports."""

    def __init__(self, scenario: Scenario, root: Path) -> None:
        self.sc = scenario
        self.root = root
        self.planner_prompts: list[str] = []
        self.calls: list[str] = []

    # -- roles ---------------------------------------------------------------------

    def role(self, system: str, task: str) -> str | None:
        if task.startswith("Targeted follow-up"):
            return "followup"
        return next((r for r, marker in _ROLE_MARKERS if marker in system), None)

    def actions(self, role: str, task: str) -> tuple[list[tuple[str, dict]], list[dict]]:
        """(reads, finding inputs) for a role invocation."""
        reads: list[tuple[str, dict]] = []
        cites: list[tuple[str, str]] = []
        if role == "followup":
            m = _LOCATOR_RE.search(task)
            if m:
                locator = m.group(1).rstrip(".")
                rel = (
                    str(Path(locator).relative_to(self.root))
                    if locator.startswith(str(self.root))
                    else locator
                )
                tool = "list_directory" if "list_directory" in m.group(0) else "read_evidence_file"
                reads.append((tool, {"path": locator}))
                cites = list(self.sc.followup.get(rel, []))
        else:
            for r in self.sc.reads.get(role, []):
                if r.tool == "zeek_focus":
                    reads.append(("zeek_conn_summary", {"focus_ip": r.target}))
                else:
                    reads.append(("read_evidence_file", {"path": str(self.root / r.target)}))
                cites += r.cites
        findings = []
        for i, (quote, title) in enumerate(cites):
            findings.append(
                {
                    "id": f"{role}-{i + 1}",
                    "title": title,
                    "description": title,
                    "confidence": "MEDIUM",
                    "technique": "T1041" if "exfil" in title else None,
                    "source_tool_output": quote,
                    "citations": [{"quote": quote}],
                }
            )
        for f in findings:
            if f["technique"] is None:
                del f["technique"]
        return reads, findings

    # -- tool-free asks --------------------------------------------------------------

    def ask(self, system: str, user: str) -> str:
        from .agents.transfers import CLAIM_AUDITOR_MARKER, PLANNER_MARKER

        if PLANNER_MARKER in system:
            self.calls.append("planner")
            self.planner_prompts.append(user)
            if self.sc.planner_text is not None:
                return self.sc.planner_text
            return self._plan(user)
        if CLAIM_AUDITOR_MARKER in system:
            self.calls.append("claim_audit")
            return json.dumps({"status": self.sc.claim_verdict, "rationale": "scripted"})
        if "finding auditor" in system:
            self.calls.append("audit")
            return json.dumps(
                {
                    "supported": "REJECT-ME" not in user,
                    "hallucination_risk": "none",
                    "suggested_confidence": "MEDIUM",
                    "note": "scripted",
                }
            )
        self.calls.append("expert")
        return "Scripted expert narrative."

    def _plan(self, user: str) -> str:
        data = json.loads(user)
        transfers = data["transfers"]
        sources = [
            s
            for s in data["sources"]
            if s["kind"] in ("job_log", "manifest", "receipt", "authority_record")
            and s["availability"] == "present"
            and s["examination"] != "examined"
        ]
        if not transfers:
            return "[]"
        t = transfers[0]
        src = sources[0]["source_id"] if sources else data["sources"][0]["source_id"]
        return json.dumps(
            [
                {
                    "transfer_id": t["transfer_id"],
                    "observation_ids": t["observation_ids"][:1],
                    "explanations": ["Scheduled backup", "Unauthorized copy"],
                    "missing_fact": t["open_questions"][0],
                    "source_id": src,
                }
            ]
        )

    # -- Messages transport ------------------------------------------------------------

    def responder(self, kwargs: dict[str, Any]) -> FakeMessage:
        system = kwargs.get("system", "") or ""
        messages = kwargs.get("messages", [])
        if not kwargs.get("tools"):
            return text(self.ask(system, messages[-1]["content"]))
        task = messages[0]["content"]
        role = self.role(system, task)
        turn = sum(1 for m in messages if m["role"] == "assistant")
        if role is None:
            return text("No scripted actions.")
        reads, findings = self.actions(role, task)
        if role == "followup" and self.sc.followup_loop and reads:
            name, inp = reads[0]
            return tool_call((f"loop-{turn}", name, {**inp, "hypothesis": "scripted loop"}))
        if turn == 0 and reads:
            return tool_call(
                *[(f"{role}-r{i}", name, {**inp, "hypothesis": "scripted read"})
                  for i, (name, inp) in enumerate(reads)]
            )  # fmt: skip
        if turn <= 1 and findings:
            return tool_call(
                *[(f"{role}-f{i}", "record_finding", {**f, "hypothesis": "scripted finding"})
                  for i, f in enumerate(findings)]
            )  # fmt: skip
        return text(f"{role} done.")

    # -- SDK-style transport -------------------------------------------------------------

    def drive(self, system: str, task: str, dispatch: Callable[[str, dict], str]) -> str:
        role = self.role(system, task)
        if role is None:
            return "No scripted actions."
        reads, findings = self.actions(role, task)
        if role == "followup" and self.sc.followup_loop:
            reads = reads[:1] * 20  # the SDK would keep calling until its own caps stop it
        for name, inp in reads:
            dispatch(name, {**inp, "hypothesis": "scripted read"})
        for f in findings:
            dispatch("record_finding", {**f, "hypothesis": "scripted finding"})
        return f"{role} done."


# -- replay ---------------------------------------------------------------------------

VARIANTS = ("legacy", "assessment", "fixed", "conditional")


def write_case(sc: Scenario, base: Path, variant: str) -> Path:
    """Write the scenario evidence and a case YAML; return the case file path."""
    ev = base / "ev"
    for rel, body in sc.files.items():
        p = ev / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    ev.mkdir(parents=True, exist_ok=True)
    assessment = variant != "legacy"
    followup = variant in ("fixed", "conditional")
    lines = [
        f"case_id: {sc.name}-{variant}",
        "evidence_scope: [ev]",
        "workspace: ws",
        f"internal_networks: [{', '.join(sc.internal_networks)}]",
        f"transfer_assessment: {str(assessment).lower()}",
        f"transfer_followup: {str(followup).lower()}",
        f"transfer_authority_sources: [{', '.join('ev/' + a for a in sc.authority)}]",
    ]
    path = base / "case.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def score(sc: Scenario, result: Any, variant: str) -> dict[str, Any]:
    """Per-transfer outcomes against labels plus control-flow counters."""
    from .agents import reporter

    q10 = reporter.build_compromise_answers(result).split("### 10.")[1].split("### 11.")[0]
    row: dict[str, Any] = {"scenario": sc.name, "variant": variant}
    outcomes: dict[str, str] = {}
    if variant == "legacy":
        claimed = "**Yes" in q10
        for key in sc.labels:
            outcomes[key] = "confirmed exfiltration" if claimed else "inconclusive"
        row["case_level_confirmation"] = claimed
    else:
        for key in sc.labels:
            match = [a for a in result.transfer_assessments if key in a.key]
            outcomes[key] = match[0].outcome if len(match) == 1 else f"absent({len(match)})"
    row["outcomes"] = outcomes
    row["expected"] = dict(sc.labels)
    row["correct"] = all(outcomes.get(k) == v for k, v in sc.labels.items())
    row["false_confirmations"] = sum(
        1
        for k, v in sc.labels.items()
        if outcomes.get(k) == "confirmed exfiltration" and v != "confirmed exfiltration"
    ) + (1 if variant == "legacy" and not sc.labels and "**Yes" in q10 else 0)
    row["missed_disclosures"] = sum(
        1
        for k, v in sc.labels.items()
        if v == "confirmed exfiltration" and outcomes.get(k) != "confirmed exfiltration"
    )
    t = getattr(result, "transfer", None)
    row["assignments"] = 1 if t and t.decision.get("assignment") else 0
    row["deferred"] = sum(
        1 for p in (t.decision.get("proposals", []) if t else []) if p["status"] == "deferred"
    )
    row["unresolved"] = sum(1 for v in outcomes.values() if v == "inconclusive")
    row["planning_requests"] = t.planning_requests if t else 0
    row["inventory_calls"] = t.inventory_calls if t else 0
    row["followup_calls"] = t.followup_calls if t else 0
    row["stop"] = (t.decision.get("stop") or {}).get("reason") if t else None
    row["citation_losses"] = (t.cache.get("losses") if t else {}) or {}
    row["q10"] = q10.strip()
    return row


def run_messages(sc: Scenario, base: Path, variant: str) -> dict[str, Any]:
    """Replay one scenario through the Messages ``Coordinator`` with the scripted model."""
    from .agents.coordinator import Coordinator
    from .config import CaseConfig

    case_file = write_case(sc, base, variant)
    case = CaseConfig.from_yaml(case_file)
    model = ScriptedModel(sc, case.evidence_scope[0])
    client = FakeClient(model.responder)
    coord = Coordinator(case, client, max_iterations=2)
    coord.transfer_policy = "fixed" if variant == "fixed" else "conditional"
    t0 = time.monotonic()
    result = coord.run()
    row = score(sc, result, variant)
    row["elapsed_s"] = round(time.monotonic() - t0, 4)
    row["model_requests"] = len(client.calls)
    row["gateway_calls"] = sum(
        1
        for line in case.audit_dir.joinpath("tool-calls.jsonl").read_text().splitlines()
        if '"kind": "tool_call"' in line
    )
    row["tokens"] = "unavailable (scripted client reports no usage)"
    row["runtime"] = "messages"
    return row
