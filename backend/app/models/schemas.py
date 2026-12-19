"""Core data structures. Plain dataclasses so the core has no framework dependency."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ALLOW = "ALLOW"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
EFFECTS = (ALLOW, DENY, REQUIRE_APPROVAL)
# Most restrictive wins when several policies match.
EFFECT_STRICTNESS = {ALLOW: 0, REQUIRE_APPROVAL: 1, DENY: 2}

DATA_LABELS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")
SENSITIVITIES = ("LOW", "MEDIUM", "HIGH")

# ActionRequest statuses
ST_EXECUTED = "EXECUTED"
ST_DENIED = "DENIED"
ST_PENDING = "PENDING_APPROVAL"
ST_REJECTED = "REJECTED"
ST_EXPIRED = "EXPIRED"
ST_STALE = "STALE_APPROVAL"  # policy changed after approval -> needs a fresh review
ST_FAILED = "EXECUTION_FAILED"
ST_AUTHORISED = "AUTHORISED"  # caller (e.g. Salesforce) may execute once
ST_CONSUMED = "CONSUMED"      # caller has used its one-time authorisation


@dataclass
class ActionRequest:
    """Standard action request format sent by an agent."""
    agent_id: str
    tool_name: str
    resource: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    destination: str = "internal"
    data_labels: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ActionRequest":
        return cls(
            agent_id=str(d.get("agent_id", "")),
            tool_name=str(d.get("tool_name", "")),
            resource=str(d.get("resource", "") or ""),
            arguments=dict(d.get("arguments") or {}),
            destination=str(d.get("destination", "internal") or "internal"),
            data_labels=[str(x).upper() for x in (d.get("data_labels") or [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskReason:
    factor: str
    points: int
    detail: str


@dataclass
class Decision:
    decision: str
    reason: str
    risk_score: int = 0
    risk_level: str = "LOW"
    risk_reasons: list[RiskReason] = field(default_factory=list)
    matched_policy: str | None = None
    policy_version: int = 0
    pii_findings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
