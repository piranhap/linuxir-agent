"""Case configuration: what evidence is in scope and where output goes.

The :class:`CaseConfig` is the single source of truth for the two path domains the
:class:`~linuxir.guardrails.constraints.ConstraintEnforcer` enforces:

* ``evidence_scope`` — directories holding the evidence under analysis. **Read-only.**
  Every tool-call path argument must resolve inside one of these prefixes, and no tool
  may write/delete/modify anything here.
* ``workspace`` (vault + audit dir + corrections) — where the agent writes its notes,
  findings, audit log, and self-learning log. Writable.

Keeping the two domains explicit and separate is what lets the enforcer allow legitimate
report writes while still blocking any mutation of evidence.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path

import yaml


@dataclass(frozen=True)
class CaseConfig:
    """Immutable description of a single investigation."""

    case_id: str
    evidence_scope: tuple[Path, ...]
    workspace: Path
    internal_networks: tuple[IPv4Network | IPv6Network, ...] = ()
    # Transfer pilot (DESIGN-0004 / ADR-0002). Both default to false; follow-up requires
    # assessment. Authority sources are case-scoped approval, denial or policy records.
    transfer_assessment: bool = False
    transfer_followup: bool = False
    transfer_authority_sources: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        for name in ("transfer_assessment", "transfer_followup"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")
        if self.transfer_followup and not self.transfer_assessment:
            raise ValueError("transfer_followup requires transfer_assessment: true")
        for src in self.transfer_authority_sources:
            if not any(_within(src, root) for root in self.evidence_scope):
                raise ValueError(f"transfer_authority_sources entry outside evidence scope: {src}")

    @property
    def pilot_mode(self) -> str | None:
        """``None`` (legacy), ``"assessment"`` or ``"followup"``."""
        if self.transfer_followup:
            return "followup"
        if self.transfer_assessment:
            return "assessment"
        return None

    @property
    def vault_path(self) -> Path:
        """Obsidian-style notes vault (writable)."""
        return self.workspace / "vault"

    @property
    def audit_dir(self) -> Path:
        """Append-only JSONL audit logs (writable)."""
        return self.workspace / "audit"

    @property
    def corrections_dir(self) -> Path:
        """Self-learning / self-correction log (writable)."""
        return self.workspace / "Corrections"

    @property
    def writable_roots(self) -> tuple[Path, ...]:
        """Path prefixes the enforcer permits writes to."""
        return (self.vault_path, self.audit_dir, self.corrections_dir)

    def ensure_workspace(self) -> None:
        """Create the writable workspace directories (never touches evidence)."""
        for d in self.writable_roots:
            d.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_yaml(cls, path: str | os.PathLike[str]) -> CaseConfig:
        """Load a case from a YAML file.

        Expected shape::

            case_id: demo-001
            evidence_scope:
              - /mnt/evidence
            workspace: ./out/demo-001
        """
        raw = yaml.safe_load(Path(path).read_text())
        base = Path(path).resolve().parent
        scope = tuple(_resolve(base, p) for p in raw["evidence_scope"])
        workspace = _resolve(base, raw["workspace"])
        networks = raw.get("internal_networks", [])
        if not isinstance(networks, list) or not all(isinstance(n, str) for n in networks):
            raise ValueError("internal_networks must be a list of CIDR strings")
        flags = {}
        for name in ("transfer_assessment", "transfer_followup"):
            value = raw.get(name, False)
            if not isinstance(value, bool):  # strict: no "yes"/1/"true" strings
                raise ValueError(f"{name} must be a YAML boolean (true/false)")
            flags[name] = value
        authority = raw.get("transfer_authority_sources", [])
        if not isinstance(authority, list) or not all(isinstance(p, str) and p for p in authority):
            raise ValueError("transfer_authority_sources must be a list of paths")
        return cls(
            case_id=str(raw["case_id"]),
            evidence_scope=scope,
            workspace=workspace,
            internal_networks=tuple(ip_network(n) for n in networks),
            transfer_authority_sources=tuple(_resolve(base, p) for p in authority),
            **flags,
        )


def _resolve(base: Path, p: str) -> Path:
    """Resolve ``p`` against ``base`` if relative, then canonicalize."""
    pp = Path(p)
    if not pp.is_absolute():
        pp = base / pp
    return pp.resolve()


def _within(path: Path, root: Path) -> bool:
    """Realpath containment (symlinks resolved), matching the enforcer's scope check."""
    try:
        Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
    except ValueError:
        return False
    return True
