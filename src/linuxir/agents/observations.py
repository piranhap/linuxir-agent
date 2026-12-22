"""Case inventory and cited observations (DESIGN-0004, phase 1).

Two deterministic pieces shared by both runtimes:

* :class:`Inventory` — opaque, case-local source IDs built from the scoped case roots and
  from metadata the gateway already returned. Extra discovery happens only through bounded
  ``list_directory`` calls dispatched via :meth:`ToolGateway.dispatch`; this module never
  walks evidence itself. Availability (present, unreadable, missing, unknown) is tracked
  separately from examination (pending, partial, examined). Absence is recorded only after
  a complete listing of the expected location.
* :func:`extract_observations` — typed fields parsed from *verified* citation spans with the
  citation IDs, extraction method and verification state of every value. Missing evidence
  stays unknown, competing values become a conflict, and rejected candidates never reach
  decisions.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..citations import ReadRecord
from ..findings import Citation, Finding, ProposedField

if TYPE_CHECKING:
    from ..gateway import ToolGateway

logger = logging.getLogger(__name__)

# -- sources -----------------------------------------------------------------------

SOURCE_KINDS = (
    "directory",
    "job_log",
    "manifest",
    "authority_record",
    "receipt",
    "flow",
    "other",
)
_KIND_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("manifest", re.compile(r"manifest|inventory\.(?:txt|csv|json)$", re.I)),
    ("receipt", re.compile(r"receipt|deliver", re.I)),
    ("flow", re.compile(r"(?:^conn\.json$|\.pcapng?$|\.cap$)", re.I)),
    ("job_log", re.compile(r"(?:job|backup|sched|cron|rsync|sync).*\.(?:log|txt|json)$", re.I)),
)


@dataclass
class Source:
    id: str
    locator: str
    kind: str
    host: str | None = None
    time_coverage: str | None = None
    availability: str = "unknown"  # present | unreadable | missing | unknown
    examination: str = "pending"  # pending | partial | examined
    reason: str = ""
    citation_ids: list[str] = field(default_factory=list)
    listing: str = "none"  # directories: none | complete | partial

    def planner_view(self) -> dict[str, Any]:
        """What the planner may see: no paths, only IDs and verified metadata."""
        return {
            "source_id": self.id,
            "kind": self.kind,
            "host": self.host,
            "time_coverage": self.time_coverage,
            "availability": self.availability,
            "examination": self.examination,
        }


def candidate_kind(name: str) -> str:
    """A filename suggests a candidate kind only; it never establishes authority."""
    for kind, pattern in _KIND_HINTS:
        if pattern.search(name):
            return kind
    return "other"


class Inventory:
    """Opaque case-local source IDs over the scoped roots (one per run)."""

    def __init__(self, roots: tuple[Path, ...], authority: tuple[Path, ...] = ()) -> None:
        self.roots = tuple(Path(r) for r in roots)
        self.authority = {str(p) for p in authority}
        self._by_locator: dict[str, Source] = {}
        self._order: list[str] = []
        self.calls: list[dict[str, Any]] = []  # inventory calls, recorded apart from follow-up
        for root in self.roots:
            self._add(str(root), "directory")
        for path in sorted(self.authority, key=self._sort_key):
            self._add(path, "authority_record")

    # IDs are assigned in sorted root / relative-path order and reused per locator.
    def _sort_key(self, locator: str) -> tuple[int, str]:
        for i, root in enumerate(self.roots):
            try:
                return (i, str(Path(locator).relative_to(root)))
            except ValueError:
                continue
        return (len(self.roots), locator)

    def _add(self, locator: str, kind: str) -> Source:
        if locator in self._by_locator:
            return self._by_locator[locator]
        if locator in self.authority:
            kind = "authority_record"
        src = Source(id=f"S{len(self._order) + 1}", locator=locator, kind=kind)
        self._by_locator[locator] = src
        self._order.append(locator)
        return src

    @property
    def sources(self) -> list[Source]:
        return [self._by_locator[loc] for loc in self._order]

    def get(self, source_id: str) -> Source | None:
        return next((s for s in self.sources if s.id == source_id), None)

    def by_locator(self, locator: str) -> Source | None:
        return self._by_locator.get(locator)

    # -- updates from gateway results ---------------------------------------------

    def apply_listing(self, locator: str, read: ReadRecord | None, *, blocked: str = "") -> None:
        """Fold one ``list_directory`` result in. Incomplete listings leave coverage unknown."""
        src = self._add(locator, "directory")
        if blocked:
            src.availability, src.reason, src.listing = "unknown", blocked, "partial"
            return
        if read is None or read.status in ("unavailable", "error"):
            src.availability = "unknown"
            src.reason = "listing unavailable" if read is None else f"listing {read.status}"
            src.listing = "partial"
            return
        src.availability = "present"
        complete = read.status == "success" and not read.truncated
        src.listing = "complete" if complete else "partial"
        src.examination = "examined" if complete else "partial"
        if not complete:
            src.reason = "truncated or partially readable listing"
        for rec in sorted(read.records, key=lambda r: self._sort_key(r["locator"])):
            kind_char = rec.get("kind", "?")
            child = self._add(
                rec["locator"], "directory" if kind_char == "d" else candidate_kind(rec["name"])
            )
            if kind_char == "?":
                child.availability, child.reason = "unreadable", "entry could not be stat'ed"
            elif kind_char == "l":
                child.availability = "unknown"
                child.reason = "symlink not followed; every access is rechecked by the gateway"
            else:
                child.availability = "present"
        if complete:
            self._mark_missing_under(locator)

    def _mark_missing_under(self, directory: str) -> None:
        """Expected authority records absent from a *complete* listing are missing."""
        for src in self.sources:
            if (
                src.kind == "authority_record"
                and src.availability == "unknown"
                and str(Path(src.locator).parent) == directory
            ):
                src.availability = "missing"
                src.reason = "absent from a complete listing of its directory"

    def apply_read(self, read: ReadRecord) -> None:
        """Seed from a successful gateway read: the location exists and was examined."""
        if read.tool == "list_directory":
            self.apply_listing(read.locator, read)
            return
        if read.tool not in ("read_evidence_file",):
            return
        src = self._add(read.locator, candidate_kind(Path(read.locator).name))
        if read.status in ("success", "partial"):
            src.availability = "present"
            src.examination = "examined" if read.status == "success" else "partial"
        elif read.status == "unavailable":
            # A failed read is not an absence proof; only a complete parent listing is.
            src.reason = "read unavailable"

    def mark_cited(self, citation: Citation) -> None:
        if citation.verified and citation.locator:
            src = self._by_locator.get(citation.locator)
            if src is not None and citation.id not in src.citation_ids:
                src.citation_ids.append(citation.id)

    def discover(self, gateway: ToolGateway, *, agent: str, budget: int) -> int:
        """Bounded listings through the gateway. Returns the number of calls made."""
        from ..gateway import is_blocked, is_budget_exhausted

        used = 0
        while used < budget:
            target = next(
                (
                    s
                    for s in self.sources
                    if s.kind == "directory" and s.listing == "none" and s.availability != "missing"
                ),
                None,
            )
            if target is None:
                break
            used += 1
            out = gateway.dispatch(
                "list_directory",
                {
                    "path": target.locator,
                    "hypothesis": "Inventory listing to identify job logs and manifests.",
                },
                agent=agent,
            )
            last = gateway.context.last_read
            record = None
            if last is not None:
                read_id, result = last
                record = ReadRecord(
                    read_id=read_id,
                    invocation_id="",
                    agent=agent,
                    tool="list_directory",
                    locator=result.source_locator,
                    status=result.status,
                    truncated=result.truncated,
                    eligible=result.eligible,
                    records=result.records,
                )
            blocked = out if (is_blocked(out) or is_budget_exhausted(out)) else ""
            self.apply_listing(target.locator, record, blocked=blocked)
            self.calls.append({"source_id": target.id, "status": record.status if record else out})
            if is_budget_exhausted(out):
                break
        return used

    def eligible_for_read(self, source_id: str) -> bool:
        """Present, relevant and not yet fully examined. Partial directories may be listed."""
        src = self.get(source_id)
        if src is None:
            return False
        if src.kind == "directory":
            return src.availability == "present" and src.listing == "partial"
        return src.availability == "present" and src.examination != "examined"

    def planner_view(self) -> list[dict[str, Any]]:
        return [s.planner_view() for s in self.sources]


# -- fields and observations ----------------------------------------------------------

FIELD_NAMES = (
    "host",
    "account",
    "sender",
    "recipient",
    "direction",
    "timestamp",
    "job",
    "execution",
    "session",
    "object",
    "status",
    "decision",
    "action",
    "data",
    "bytes",
    "recipient_account",
    "controller",
)
_KEY_MAP = {
    "host": "host",
    "hostname": "host",
    "user": "account",
    "account": "account",
    "src": "sender",
    "sender": "sender",
    "from": "sender",
    "dst": "recipient",
    "recipient": "recipient",
    "to": "recipient",
    "dest": "recipient",
    "job": "job",
    "job_id": "job",
    "run": "execution",
    "run_id": "execution",
    "exec": "execution",
    "execution": "execution",
    "execution_id": "execution",
    "session": "session",
    "session_id": "session",
    "sid": "session",
    "object": "object",
    "file": "object",
    "sha256": "object",
    "status": "status",
    "result": "status",
    "decision": "decision",
    "approval": "decision",
    "action": "action",
    "data": "data",
    "dataset": "data",
    "direction": "direction",
    "bytes": "bytes",
    "recipient_account": "recipient_account",
    "rcpt_account": "recipient_account",
    "to_account": "recipient_account",
    "controller": "controller",
    "controlled_by": "controller",
}
_KV_RE = re.compile(r"\b([A-Za-z_]+)=(\"[^\"]*\"|[^\s,;]+)")
_ISO_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?(?![\d:])"
)
_PACKET_ROW_RE = re.compile(r"^\s*(outbound|inbound|internal|unknown) (\S+): ([\d,]+) bytes", re.M)
_DIRECTIONS = {"outbound", "inbound", "internal", "unknown"}


@dataclass
class ObservedField:
    id: str
    name: str
    value: str
    citation_ids: list[str]
    method: str  # adapter | parsed | model_candidate | derived
    state: str  # verified | unknown | conflicting | rejected
    original: str = ""
    input_field_ids: list[str] = field(default_factory=list)


@dataclass
class Observation:
    id: str
    finding_id: str
    citation_ids: list[str]
    fields: list[ObservedField]
    transfer_id: str | None = None
    agent: str | None = None
    audited: bool = False

    def values(self, name: str, *, state: str = "verified") -> set[str]:
        return {f.value for f in self.fields if f.name == name and f.state == state}

    def value(self, name: str) -> str | None:
        """The single verified value for ``name`` (None if missing or conflicting)."""
        vals = self.values(name)
        if len(vals) == 1 and not self.values(name, state="conflicting"):
            return next(iter(vals))
        return None


def to_utc(text: str) -> tuple[str | None, str]:
    """Parse an explicit-offset timestamp into UTC ISO. No offset -> unresolved (None)."""
    m = _ISO_RE.search(text)
    if not m:
        return None, ""
    raw, tz = m.group(1), m.group(2)
    if not tz:
        return None, m.group(0)
    tz = "+00:00" if tz == "Z" else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
    try:
        dt = datetime.fromisoformat(raw.replace(" ", "T") + tz)
    except ValueError:
        return None, m.group(0)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z"), m.group(0)


def parse_span(quote: str) -> list[tuple[str, str, str, str]]:
    """Deterministic extraction: ``(name, value, method, original)`` tuples from one span."""
    out: list[tuple[str, str, str, str]] = []
    for key, raw in _KV_RE.findall(quote):
        name = _KEY_MAP.get(key.lower())
        if name is None:
            continue
        value = raw.strip('"')
        if name == "direction" and value not in _DIRECTIONS:
            continue
        out.append((name, value, "parsed", f"{key}={raw}"))
    for m in _PACKET_ROW_RE.finditer(quote):
        out.append(("direction", m.group(1), "parsed", m.group(0).strip()))
        out.append(("recipient", m.group(2), "parsed", m.group(0).strip()))
        out.append(("bytes", m.group(3).replace(",", ""), "parsed", m.group(0).strip()))
    utc, original = to_utc(quote)
    if original:
        out.append(("timestamp", utc or original, "parsed" if utc else "unresolved", original))
    return out


def _adapter_fields(citation: Citation, reads: dict[str, ReadRecord]) -> list[tuple[str, str]]:
    """Typed adapter fields whose rendered row lies inside the cited span."""
    read = reads.get(citation.read_id or "")
    if read is None:
        return []
    out = []
    for rec in read.records:
        row = rec.get("row")
        if not row or row not in citation.quote:
            continue
        if rec.get("direction") in _DIRECTIONS:
            out.append(("direction", rec["direction"]))
        if rec.get("destination") and rec.get("direction") == "outbound":
            out.append(("recipient", rec["destination"]))
        if rec.get("responder") and rec.get("direction") == "outbound":
            out.append(("recipient", rec["responder"]))
        if rec.get("originator") and rec.get("direction") == "outbound":
            out.append(("sender", rec["originator"]))
        senders = [s for s in rec.get("senders", "").split(",") if s]
        if len(senders) == 1 and rec.get("direction") == "outbound":
            out.append(("sender", senders[0]))
        if rec.get("bytes"):
            out.append(("bytes", rec["bytes"]))
        if rec.get("uid"):  # Zeek connection UID names one session occurrence
            out.append(("session", rec["uid"]))
    return out


def extract_observations(
    finding: Finding,
    *,
    reads: dict[str, ReadRecord] | None = None,
    counter: list[int] | None = None,
) -> list[Observation]:
    """Keep unrelated records separate until transfer grouping verifies a link."""
    reads = reads or {}
    counter = counter if counter is not None else [0]
    observations = []
    for citation in finding.citations:
        if not citation.verified:
            continue
        for line in citation.quote.splitlines():
            if not line.strip():
                continue
            span = citation.model_copy(update={"quote": line})
            fields = []

            def add(name, value, method, original="", _fields=fields, _citation_id=citation.id):
                counter[0] += 1
                state = "unknown" if method == "unresolved" else "verified"
                _fields.append(
                    ObservedField(
                        f"K{counter[0]}", name, value, [_citation_id], method, state, original
                    )
                )

            for name, value in _adapter_fields(span, reads):
                add(name, value, "adapter")
            for name, value, method, original in parse_span(line):
                if name != "direction":
                    add(name, value, method, original)
            for pf in finding.proposed_fields:
                if (
                    pf.state == "verified"
                    and pf.name != "direction"
                    and citation.id in pf.citation_ids
                    and pf.value in line
                ):
                    add(pf.name, pf.value, "model_candidate")
            counter[0] += 1
            observations.append(
                Observation(
                    id=f"O{counter[0]}",
                    finding_id=finding.tool_call_id or finding.id,
                    citation_ids=[citation.id],
                    fields=_merge(fields),
                    agent=finding.agent,
                    audited=finding.audited and finding.confirmed,
                )
            )
    return observations


def _merge(raw: list[ObservedField]) -> list[ObservedField]:
    """Collapse duplicates (merging citations) and mark competing values conflicting."""
    merged: dict[tuple[str, str], ObservedField] = {}
    for f in raw:
        key = (f.name, f.value)
        if key in merged:
            for cid in f.citation_ids:
                if cid not in merged[key].citation_ids:
                    merged[key].citation_ids.append(cid)
            continue
        merged[key] = f
    by_name: dict[str, list[ObservedField]] = {}
    for f in merged.values():
        if f.state == "verified":
            by_name.setdefault(f.name, []).append(f)
    for name, group in by_name.items():
        if len(group) > 1 and name not in ("bytes", "timestamp", "object"):
            for f in group:
                f.state = "conflicting"
    return list(merged.values())


def check_proposed_fields(
    proposed: list[dict[str, Any]], citations: list[Citation]
) -> list[ProposedField]:
    """Validate model-proposed field values against the finding's cited spans.

    The value must occur literally in a referenced *verified* span (or be the documented
    UTC conversion of a timestamp there). It is rejected when the deterministic parser
    assigns that role a different value in the same span, so a value merely appearing in a
    log cannot be given the wrong role (e.g. a sender reported as the recipient). Literal
    matches stay ``candidate`` until the auditor confirms the finding's meaning.
    """
    out: list[ProposedField] = []
    by_index = dict(enumerate(citations))
    for item in proposed:
        name, value = str(item.get("name", "")), str(item.get("value", ""))
        refs = [
            by_index[i] for i in item.get("citations", []) if isinstance(i, int) and i in by_index
        ]
        pf = ProposedField(name=name, value=value, citation_ids=[c.id for c in refs])
        if name not in FIELD_NAMES:
            pf.state, pf.reason = "rejected", f"unsupported field '{name}'"
        elif not value:
            pf.state, pf.reason = "rejected", "empty value"
        elif not refs or not all(c.verified for c in refs):
            pf.state, pf.reason = "rejected", "cites no verified span"
        else:
            literal = any(value in c.quote for c in refs)
            converted = name == "timestamp" and any(to_utc(c.quote)[0] == value for c in refs)
            parsed_roles = {v for c in refs for (n, v, _m, _o) in parse_span(c.quote) if n == name}
            if not (literal or converted):
                pf.state, pf.reason = "rejected", "value not present in cited span"
            elif parsed_roles and value not in parsed_roles:
                pf.state = "rejected"
                pf.reason = f"cited span assigns {name}={','.join(sorted(parsed_roles))}"
            else:
                pf.reason = "literal match; meaning pending audit"
        out.append(pf)
    return out


def settle_proposed_fields(finding: Finding) -> None:
    """After audit: candidates on a confirmed finding become verified, else rejected."""
    for pf in finding.proposed_fields:
        if pf.state != "candidate":
            continue
        if finding.audited and finding.confirmed:
            pf.state, pf.reason = "verified", "literal match; auditor confirmed the claim"
        else:
            pf.state, pf.reason = "rejected", "auditor did not confirm the claim"
