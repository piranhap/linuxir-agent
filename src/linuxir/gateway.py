"""The ToolGateway — the one chokepoint every tool call passes through.

``dispatch`` is called for *every* tool the model requests, in every agent. Its contract:

    enforce (ConstraintEnforcer)  →  audit-log  →  run handler  →  audit-log result

If the enforcer raises :class:`SpoliationViolation`, the handler never runs: the call is
logged to the spoliation stream and a structured "blocked" string is returned to the model.
This ordering is the architectural guarantee — there is no path from a model tool request
to a subprocess that bypasses ``enforcer.check``.
"""

from __future__ import annotations

import contextlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .adapters.base import EvidenceResult
from .audit import JSONLAuditLogger
from .citations import CachedRead, InvocationCache, PilotRun, ReadRecord
from .config import CaseConfig
from .findings import Finding
from .guardrails.constraints import ConstraintEnforcer, SpoliationViolation
from .selfcorrect import Correction, recovery_hint

logger = logging.getLogger(__name__)

BLOCKED_PREFIX = "BLOCKED by ConstraintEnforcer:"

# Every tool call must state, up front, what the agent expects it to reveal. The hypothesis
# is recorded *before* the tool runs (see ``ToolGateway.dispatch``) and compared against the
# outcome afterwards — the single most effective check against hallucinated findings, because
# the model has to commit to an expectation it can then be caught contradicting.
HYPOTHESIS_FIELD = "hypothesis"
_HYPOTHESIS_PROP = {
    "type": "string",
    "description": (
        "REQUIRED. State, in one sentence, what you expect this tool call to reveal BEFORE "
        "you see the result. Recorded to the audit trail and compared against the outcome."
    ),
}


def with_hypothesis(input_schema: dict) -> dict:
    """Return a copy of ``input_schema`` with the mandatory ``hypothesis`` field added.

    Applied uniformly to every registered tool's schema so the model is always prompted to
    record its expectation; ``dispatch`` strips the field back out before the handler runs.
    """
    schema = dict(input_schema)
    props = dict(schema.get("properties", {}))
    props[HYPOTHESIS_FIELD] = _HYPOTHESIS_PROP
    schema["properties"] = props
    required = list(schema.get("required", []))
    if HYPOTHESIS_FIELD not in required:
        required.append(HYPOTHESIS_FIELD)
    schema["required"] = required
    return schema


@dataclass
class ToolContext:
    """Shared state handlers may read/append to (evidence config + findings store)."""

    case: CaseConfig
    audit: JSONLAuditLogger
    findings: list[Finding] = field(default_factory=list)
    corrections: list[Correction] = field(default_factory=list)
    # Set by ToolGateway.dispatch() before a handler runs, so handlers can tie their
    # records (e.g. findings) back to the audited tool call.
    current_tool_call_id: str | None = None
    last_read: tuple[str, EvidenceResult] | None = None
    # Pilot state (DESIGN-0004). All None on default cases: no cache, no pilot reads.
    pilot: PilotRun | None = None
    invocation: InvocationCache | None = None
    # Follow-up dispatch limit: counts every call (failed, blocked and submissions).
    call_budget: int | None = None
    calls_used: int = 0


BUDGET_PREFIX = "BUDGET EXHAUSTED:"


# Handlers receive validated input and shared context.
Handler = Callable[[dict, ToolContext], str | EvidenceResult]


@dataclass(frozen=True)
class ToolSpec:
    """A registered, read-only tool and the metadata the enforcer needs to vet it."""

    name: str
    description: str
    input_schema: dict
    handler: Handler
    path_params: tuple[str, ...] = ()
    command_params: tuple[str, ...] = ()
    arg_params: tuple[str, ...] = ()

    @property
    def schema_with_hypothesis(self) -> dict:
        """The input schema augmented with the mandatory ``hypothesis`` field."""
        return with_hypothesis(self.input_schema)

    def anthropic_schema(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.schema_with_hypothesis,
        }


class ToolGateway:
    """Registry + enforced dispatcher for all forensic tools."""

    def __init__(self, case: CaseConfig, audit: JSONLAuditLogger) -> None:
        self.case = case
        self.audit = audit
        self.context = ToolContext(case=case, audit=audit)
        self.enforcer = ConstraintEnforcer(
            evidence_scope=case.evidence_scope,
            writable_roots=case.writable_roots,
        )
        self._tools: dict[str, ToolSpec] = {}
        self.last_invocation_calls = 0

    # -- registration -------------------------------------------------------------

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def register_all(self, specs: list[ToolSpec]) -> None:
        for s in specs:
            self.register(s)

    def schemas_for(self, names: list[str]) -> list[dict]:
        """Anthropic tool schemas for a named subset (an agent's allowed tools)."""
        return [self._tools[n].anthropic_schema() for n in names if n in self._tools]

    @property
    def tool_names(self) -> list[str]:
        return list(self._tools)

    @property
    def specs(self) -> list[ToolSpec]:
        """All registered tool specs (used to build the in-process MCP server)."""
        return list(self._tools.values())

    # -- pilot invocation lifecycle --------------------------------------------------

    def attach_pilot(self, pilot: PilotRun | None) -> None:
        self.context.pilot = pilot

    @contextlib.contextmanager
    def invocation(self, agent: str | None = None, *, call_budget: int | None = None):
        """Scope one role invocation: fresh citation cache, optional dispatch budget.

        The cache is released when the block exits for any reason, including cancellation
        or an exception, so cited text never outlives the invocation that read it.
        """
        ctx = self.context
        previous = (ctx.invocation, ctx.call_budget, ctx.calls_used)
        cache = ctx.pilot.new_invocation(agent) if ctx.pilot is not None else None
        ctx.invocation = cache
        ctx.call_budget, ctx.calls_used = call_budget, 0
        try:
            yield cache
        finally:
            self.last_invocation_calls = ctx.calls_used
            if cache is not None and ctx.pilot is not None:
                ctx.pilot.end_invocation(cache)
            ctx.invocation, ctx.call_budget, ctx.calls_used = previous

    def read_reference(self) -> str | None:
        """Metadata line naming the last eligible read (pilot only), sent beside the text."""
        ctx = self.context
        if ctx.invocation is None or ctx.last_read is None:
            return None
        read_id, result = ctx.last_read
        if ctx.invocation.get(read_id) is None:
            return None
        return f"[linuxir read_id={read_id}] cite this read in record_finding.citations"

    def _capture(self, call_id: str, tool_name: str, result: EvidenceResult, agent) -> None:
        """Copy an eligible payload into the invocation cache before any recovery hint."""
        ctx = self.context
        ctx.last_read = (call_id, result)
        if ctx.pilot is None:
            return
        inv = ctx.invocation
        ctx.pilot.record_read(
            ReadRecord(
                read_id=call_id,
                invocation_id=inv.invocation_id if inv else "",
                agent=agent,
                tool=tool_name,
                locator=result.source_locator,
                status=result.status,
                truncated=result.truncated,
                eligible=result.eligible and inv is not None,
                coverage=result.coverage,
                records=result.records,
            )
        )
        if inv is not None and result.eligible:
            inv.add(
                CachedRead(
                    read_id=call_id,
                    run_id=ctx.pilot.run_id,
                    invocation_id=inv.invocation_id,
                    tool=tool_name,
                    locator=result.source_locator,
                    text=result.evidence_text,
                    complete=result.complete,
                    records=result.records,
                )
            )

    # -- the chokepoint -----------------------------------------------------------

    def dispatch(
        self,
        tool_name: str,
        tool_input: dict,
        *,
        agent: str | None = None,
        usage: dict[str, Any] | None = None,
    ) -> str:
        """Validate, log, and (if permitted) execute a single tool call.

        ``usage`` is the token usage of the LLM turn that requested this call (raw-API path
        only); it is attributed to every tool call that turn emitted in the audit log.
        """
        self.context.last_read = None
        call_id = str(uuid.uuid4())

        # The hypothesis travels in the tool input (every schema carries the field); pull it
        # out here so it is recorded *before* execution and never reaches the handler.
        tool_input = dict(tool_input)
        hypothesis = tool_input.pop(HYPOTHESIS_FIELD, None)

        ctx = self.context
        spec = self._tools.get(tool_name)
        try:
            # The enforcer always runs first, so a blocked attempt reaches the spoliation
            # stream even after a follow-up budget is spent.
            self.enforcer.check(
                tool_name,
                tool_input,
                is_registered=spec is not None,
                path_params=spec.path_params if spec else (),
                command_params=spec.command_params if spec else (),
                arg_params=spec.arg_params if spec else (),
            )
        except SpoliationViolation as exc:
            ctx.calls_used += 1  # blocked calls count toward the follow-up limit
            self.audit.log_call(
                tool_call_id=call_id,
                tool=tool_name,
                tool_input=tool_input,
                decision="blocked",
                agent=agent,
                detail=exc.reason,
                hypothesis=hypothesis,
                usage=usage,
            )
            self.audit.log_spoliation(
                tool=tool_name, tool_input=tool_input, reason=exc.reason, agent=agent
            )
            logger.warning("blocked %s (agent=%s): %s", tool_name, agent, exc.reason)
            return f"{BLOCKED_PREFIX} {exc.reason}"

        # Permitted — run the handler. (spec is non-None here: unregistered tools are
        # rejected by the enforcer above. Checked explicitly, not with assert, so the
        # invariant survives `python -O`.)
        if spec is None:
            raise RuntimeError(f"unregistered tool '{tool_name}' passed the enforcer")
        # Follow-up limit: stop *before* the call that would exceed the budget. Every
        # dispatch counts, including blocked calls, failures and finding submissions.
        if ctx.call_budget is not None and ctx.calls_used >= ctx.call_budget:
            self.audit.log_call(
                tool_call_id=call_id,
                tool=tool_name,
                tool_input=tool_input,
                decision="budget_exhausted",
                agent=agent,
                detail=f"limit {ctx.call_budget} calls",
                hypothesis=hypothesis,
                usage=usage,
            )
            return f"{BUDGET_PREFIX} follow-up limit of {ctx.call_budget} calls reached"
        ctx.calls_used += 1
        # Handlers read the id to tie their records (e.g. findings) to this audited call;
        # it is cleared afterwards so nothing outside dispatch() inherits a stale id.
        self.context.current_tool_call_id = call_id
        try:
            result = spec.handler(tool_input, self.context)
        except Exception as exc:  # noqa: BLE001 — adapter errors are reported, not fatal
            self.audit.log_call(
                tool_call_id=call_id,
                tool=tool_name,
                tool_input=tool_input,
                decision="error",
                agent=agent,
                detail=repr(exc),
                hypothesis=hypothesis,
                usage=usage,
            )
            logger.info("tool error in %s (agent=%s): %r", tool_name, agent, exc)
            return f"[tool error] {tool_name}: {exc!r}"
        finally:
            self.context.current_tool_call_id = None

        if isinstance(result, EvidenceResult):
            self._capture(call_id, tool_name, result, agent)
            result = result.render()
        result = result if isinstance(result, str) else str(result)
        self.audit.log_call(
            tool_call_id=call_id,
            tool=tool_name,
            tool_input=tool_input,
            decision="allowed",
            agent=agent,
            hypothesis=hypothesis,
            outcome=result[:500],
            usage=usage,
        )

        # Self-correction: if the result matches a known failure shape, record the
        # remediation and append it so the model is prompted to recover next turn.
        if correction := recovery_hint(tool_name, result):
            self.context.corrections.append(correction)
            self.audit.log_event(
                kind="self_correction",
                agent=agent,
                tool=tool_name,
                trigger=correction.trigger,
            )
            result = f"{result}\n\n[self-correction] {correction.hint}"
        return result


def is_blocked(result: str) -> bool:
    """True if a dispatch result is a guardrail block."""
    return result.startswith(BLOCKED_PREFIX)


def is_budget_exhausted(result: str) -> bool:
    """True if a dispatch was refused by the follow-up call limit."""
    return result.startswith(BUDGET_PREFIX)
