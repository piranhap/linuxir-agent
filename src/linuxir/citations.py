"""Verified citations: bind a finding's quotes to the exact gateway read they came from.

DESIGN-0004 ("Verify the source of each observation"). During a pilot run the gateway copies
every *eligible* evidence payload (a structured :class:`~linuxir.adapters.base.EvidenceResult`
with status ``success`` or ``partial``) into a per-invocation cache *before* recovery hints
are appended. At finding submission each quote is checked exactly against that cache.

Rules enforced here:

* Only eligible reads from the same run and the same role invocation can support a quote.
  Blocked calls, adapter errors, diagnostics and recovery text never enter the cache.
* Matching is exact, on zero-based Unicode character offsets with an exclusive end.
* A quote that occurs more than once is accepted only when a read reference plus offsets,
  or a longer unique quote, identifies one occurrence. A reference never overrides a text
  mismatch. The same artifact span seen in repeated reads counts once.
* The cache holds at most 8 MiB of UTF-8 text per active invocation, evicts the oldest
  whole reads first, skips single oversized reads, and is released when the invocation
  ends, including on cancellation. Discarding a read never upgrades an unmatched quote.

Nothing here touches evidence: it only sees text the gateway already returned.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from .findings import Citation

logger = logging.getLogger(__name__)

CACHE_LIMIT_BYTES = 8 * 1024 * 1024

# Results that mean "a real quote could not be checked" (loss), as opposed to a mismatch.
LOSS_RESULTS = frozenset({"evicted", "oversized", "not_found_after_eviction"})


@dataclass(frozen=True)
class CachedRead:
    read_id: str
    run_id: str
    invocation_id: str
    tool: str
    locator: str
    text: str
    complete: bool
    records: tuple[dict[str, str], ...] = ()

    @property
    def size(self) -> int:
        return len(self.text.encode("utf-8"))


class InvocationCache:
    """Eligible read text for one role invocation (bounded, oldest-first eviction)."""

    def __init__(
        self,
        run_id: str,
        invocation_id: str,
        agent: str | None = None,
        limit_bytes: int = CACHE_LIMIT_BYTES,
    ) -> None:
        self.run_id = run_id
        self.invocation_id = invocation_id
        self.agent = agent
        self.limit_bytes = limit_bytes
        self._reads: OrderedDict[str, CachedRead] = OrderedDict()
        self.bytes = 0
        self.peak_bytes = 0
        self.evicted_ids: set[str] = set()
        self.oversized_ids: set[str] = set()
        self.closed = False

    def add(self, read: CachedRead) -> bool:
        """Cache a read; return False if it was skipped as oversized or the cache is closed."""
        if self.closed:
            return False
        size = read.size
        if size > self.limit_bytes:
            self.oversized_ids.add(read.read_id)
            logger.info(
                "citation cache skipped oversized read %s (%d bytes > %d)",
                read.read_id,
                size,
                self.limit_bytes,
            )
            return False
        while self._reads and self.bytes + size > self.limit_bytes:
            old_id, old = self._reads.popitem(last=False)
            self.bytes -= old.size
            self.evicted_ids.add(old_id)
            logger.info("citation cache evicted read %s (%d bytes)", old_id, old.size)
        self._reads[read.read_id] = read
        self.bytes += size
        self.peak_bytes = max(self.peak_bytes, self.bytes)
        return True

    def get(self, read_id: str) -> CachedRead | None:
        return self._reads.get(read_id)

    def reads(self) -> list[CachedRead]:
        return list(self._reads.values())

    @property
    def evictions(self) -> int:
        return len(self.evicted_ids)

    def close(self) -> None:
        """Release cached text. Idempotent; called on normal end and on cancellation."""
        self._reads.clear()
        self.bytes = 0
        self.closed = True


@dataclass
class ReadRecord:
    """Run-level metadata about one structured gateway read (no evidence text)."""

    read_id: str
    invocation_id: str
    agent: str | None
    tool: str
    locator: str
    status: str
    truncated: bool
    eligible: bool
    coverage: str = ""
    records: tuple[dict[str, str], ...] = ()


@dataclass
class PilotRun:
    """State shared by every gateway in one enabled investigation run.

    Holds metadata only. Evidence text lives in per-invocation caches, which are released
    when each invocation ends.
    """

    mode: str  # "assessment" | "followup"
    run_id: str = field(default_factory=lambda: f"R-{uuid.uuid4().hex[:12]}")
    reads: list[ReadRecord] = field(default_factory=list)
    _owner: dict[str, str] = field(default_factory=dict)  # read_id -> invocation_id
    _ineligible: set[str] = field(default_factory=set)
    citation_results: Counter = field(default_factory=Counter)
    peak_cache_bytes: int = 0
    evictions: int = 0
    oversized: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _seq: int = 0

    @property
    def followup_enabled(self) -> bool:
        return self.mode == "followup"

    def new_invocation(self, agent: str | None = None) -> InvocationCache:
        with self._lock:
            self._seq += 1
            inv = f"I{self._seq}"
        return InvocationCache(self.run_id, inv, agent)

    def end_invocation(self, cache: InvocationCache) -> None:
        with self._lock:
            self.peak_cache_bytes = max(self.peak_cache_bytes, cache.peak_bytes)
            self.evictions += cache.evictions
            self.oversized += len(cache.oversized_ids)
        cache.close()

    def record_read(self, rec: ReadRecord) -> None:
        with self._lock:
            self.reads.append(rec)
            self._owner[rec.read_id] = rec.invocation_id
            if not rec.eligible:
                self._ineligible.add(rec.read_id)

    def owner_of(self, read_id: str) -> str | None:
        with self._lock:
            return self._owner.get(read_id)

    def is_ineligible(self, read_id: str) -> bool:
        with self._lock:
            return read_id in self._ineligible

    def count(self, result: str) -> None:
        with self._lock:
            self.citation_results[result] += 1

    def losses_by_cause(self) -> dict[str, int]:
        with self._lock:
            return {k: v for k, v in self.citation_results.items() if k in LOSS_RESULTS}


def _occurrences(text: str, quote: str) -> list[int]:
    out, i = [], text.find(quote)
    while i != -1:
        out.append(i)
        i = text.find(quote, i + 1)
    return out


def verify_quote(
    cache: InvocationCache | None,
    run: PilotRun | None,
    *,
    citation_id: str,
    quote: str,
    read_id: str | None = None,
    start: int | None = None,
    end: int | None = None,
) -> Citation:
    """Check one quote against the active invocation's eligible reads."""

    def done(
        result: str,
        *,
        read_id: str | None = read_id,
        start: int | None = start,
        end: int | None = end,
        locator: str | None = None,
        tool: str | None = None,
    ) -> Citation:
        c = Citation(
            id=citation_id,
            run_id=run.run_id if run else None,
            invocation_id=cache.invocation_id if cache else None,
            read_id=read_id,
            locator=locator,
            tool=tool,
            quote=quote,
            start=start,
            end=end,
            result=result,
            verified=result == "verified",
        )
        if run is not None:
            run.count(result)
        return c

    if not quote or not quote.strip():
        return done("empty")
    if cache is None or cache.closed or run is None:
        return done("no_active_invocation")
    if (start is None) != (end is None):
        return done("invalid_offsets")

    if read_id:
        read = cache.get(read_id)
        if read is None:
            if read_id in cache.evicted_ids:
                return done("evicted")
            if read_id in cache.oversized_ids:
                return done("oversized")
            if run.is_ineligible(read_id):
                return done("ineligible")
            owner = run.owner_of(read_id)
            if owner is not None and owner != cache.invocation_id:
                return done("cross_invocation")
            return done("unknown_read")
        loc, tool = read.locator, read.tool
        if start is not None and end is not None:
            if not (0 <= start < end <= len(read.text)) or read.text[start:end] != quote:
                return done("mismatch", locator=loc, tool=tool)
            return done("verified", locator=loc, tool=tool)
        hits = _occurrences(read.text, quote)
        if len(hits) == 1:
            return done("verified", start=hits[0], end=hits[0] + len(quote), locator=loc, tool=tool)
        return done("ambiguous" if hits else "mismatch", locator=loc, tool=tool)

    if start is not None:
        return done("invalid_offsets")
    # No reference: search every cached read in this invocation. The same artifact span
    # seen in repeated reads (same locator, same offset) is one occurrence.
    spans: dict[tuple[str, str, int], CachedRead] = {}
    for read in cache.reads():
        for i in _occurrences(read.text, quote):
            spans.setdefault((read.tool, read.locator, i), read)
    if len(spans) == 1:
        (tool, locator, i), read = next(iter(spans.items()))
        return done(
            "verified",
            read_id=read.read_id,
            locator=locator,
            tool=tool,
            start=i,
            end=i + len(quote),
        )
    if spans:
        return done("ambiguous")
    if cache.evicted_ids or cache.oversized_ids:
        return done("not_found_after_eviction")
    return done("mismatch")


def dedupe_support(citations: list[Citation]) -> list[Citation]:
    """Count each verified artifact span once, however many reads returned it."""
    seen: set[tuple] = set()
    out = []
    for c in citations:
        if not c.verified:
            continue
        key = (c.tool, c.locator, c.start, c.end)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out
