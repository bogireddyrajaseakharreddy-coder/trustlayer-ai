"""Deterministic policy engine.

Same input + same policy set => same decision. No LLM is involved in the
decision. Evaluation order:

1. Hard checks: unknown/disabled agent, unknown/disabled tool  -> DENY
2. Sensitive-data scan and risk score
3. Every enabled policy whose `match` block fits is collected.
   The MOST RESTRICTIVE effect wins (DENY > REQUIRE_APPROVAL > ALLOW);
   ties are broken by higher priority, then by policy name.
4. No matching policy -> DENY (default-deny fallback).
"""
from __future__ import annotations

from typing import Any

from app.config import Settings
from app.models.schemas import (ALLOW, DATA_LABELS, DENY, EFFECT_STRICTNESS, EFFECTS,
                                ActionRequest, Decision)
from app.security import pii
from app.services import risk

MATCH_KEYS = {
    "tools": list, "roles": list, "agents": list, "destinations": list,
    "data_labels_any": list, "min_risk": int, "max_risk": int,
    "contains_pii": bool, "contains_secret": bool,
}


class PolicyValidationError(ValueError):
    pass


def validate_rule(rule: Any) -> dict:
    """Validate a policy rule before it is saved. Raises PolicyValidationError."""
    if not isinstance(rule, dict):
        raise PolicyValidationError("rule must be an object")
    unknown_top = set(rule) - {"match", "effect", "description"}
    if unknown_top:
        raise PolicyValidationError(f"unknown rule keys: {sorted(unknown_top)}")
    if rule.get("effect") not in EFFECTS:
        raise PolicyValidationError(f"effect must be one of {EFFECTS}")
    match = rule.get("match", {})
    if not isinstance(match, dict):
        raise PolicyValidationError("match must be an object")
    for key, value in match.items():
        if key not in MATCH_KEYS:
            raise PolicyValidationError(f"unknown match key: {key}")
        expected = MATCH_KEYS[key]
        if expected is int and (isinstance(value, bool) or not isinstance(value, int)):
            raise PolicyValidationError(f"{key} must be an integer")
        if expected is bool and not isinstance(value, bool):
            raise PolicyValidationError(f"{key} must be true/false")
        if expected is list and (not isinstance(value, list) or not all(isinstance(v, str) for v in value)):
            raise PolicyValidationError(f"{key} must be a list of strings")
    for label in match.get("data_labels_any", []):
        if label.upper() not in DATA_LABELS:
            raise PolicyValidationError(f"unknown data label: {label}")
    for dest in match.get("destinations", []):
        if dest not in ("internal", "external"):
            raise PolicyValidationError("destinations may only contain 'internal' or 'external'")
    return rule


def _matches(match: dict, *, req: ActionRequest, agent: dict, scope: str,
             risk_score: int, has_pii: bool, has_secret: bool) -> bool:
    if "tools" in match and req.tool_name not in match["tools"]:
        return False
    if "roles" in match and agent.get("role") not in match["roles"]:
        return False
    if "agents" in match and agent.get("id") not in match["agents"]:
        return False
    if "destinations" in match and scope not in match["destinations"]:
        return False
    if "data_labels_any" in match and not set(l.upper() for l in match["data_labels_any"]) & set(req.data_labels):
        return False
    if "min_risk" in match and risk_score < match["min_risk"]:
        return False
    if "max_risk" in match and risk_score > match["max_risk"]:
        return False
    if "contains_pii" in match and has_pii != match["contains_pii"]:
        return False
    if "contains_secret" in match and has_secret != match["contains_secret"]:
        return False
    return True


def evaluate(req: ActionRequest, agent: dict | None, tool: dict | None,
             policies: list[dict], policy_version: int, settings: Settings) -> Decision:
    # 1. Hard checks
    if agent is None:
        return Decision(DENY, "Unknown agent", policy_version=policy_version, matched_policy="builtin:unknown_agent")
    if agent.get("status") != "active":
        return Decision(DENY, "Agent is disabled", policy_version=policy_version, matched_policy="builtin:disabled_agent")
    if tool is None:
        return Decision(DENY, f"Unknown tool '{req.tool_name}' - only registered tools can be requested",
                        policy_version=policy_version, matched_policy="builtin:unknown_tool")
    if not tool.get("enabled"):
        return Decision(DENY, f"Tool '{tool['name']}' is disabled", policy_version=policy_version,
                        matched_policy="builtin:disabled_tool")
    unknown_labels = [l for l in req.data_labels if l not in DATA_LABELS]
    if unknown_labels:
        return Decision(DENY, f"Unknown data labels: {unknown_labels}", policy_version=policy_version,
                        matched_policy="builtin:invalid_labels")

    # 2. Sensitive data + risk
    findings = pii.scan({"resource": req.resource, "arguments": req.arguments, "destination": req.destination})
    scope, unusual = risk.classify_destination(req, settings)
    score, level, reasons = risk.score(req, tool, findings, settings, scope, unusual)
    has_secret = any(f["type"] == "secret" for f in findings)
    has_pii = any(f["type"] != "secret" for f in findings)
    public_findings = [{"type": f["type"], "path": f["path"], "masked": f["masked"]} for f in findings]

    # 3. Policies
    matched = [p for p in policies if p.get("enabled") and _matches(
        p["rule"].get("match", {}), req=req, agent=agent, scope=scope,
        risk_score=score, has_pii=has_pii, has_secret=has_secret)]
    base = dict(risk_score=score, risk_level=level, risk_reasons=reasons,
                policy_version=policy_version, pii_findings=public_findings)
    if not matched:
        return Decision(DENY, "No policy permits this action (default deny)",
                        matched_policy="builtin:default_deny", **base)
    matched.sort(key=lambda p: (-EFFECT_STRICTNESS[p["rule"]["effect"]], -p["priority"], p["name"]))
    winner = matched[0]
    effect = winner["rule"]["effect"]
    desc = winner["rule"].get("description") or winner["name"]
    others = [p["name"] for p in matched[1:]]
    reason = f"{desc} (policy '{winner['name']}' v{winner['version']}, scope={scope}, risk={score} {level})"
    if others:
        reason += f"; also matched: {', '.join(others)}"
    return Decision(effect, reason, matched_policy=winner["name"], **base)


__all__ = ["evaluate", "validate_rule", "PolicyValidationError", "ALLOW"]
