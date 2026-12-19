"""Explainable, rule-based risk scoring. Every point added has a visible reason."""
from __future__ import annotations

from urllib.parse import urlparse

from app.config import Settings
from app.models.schemas import ActionRequest, RiskReason
from app.security.pii import EMAIL_RE

SENSITIVITY_POINTS = {"LOW": 10, "MEDIUM": 25, "HIGH": 40}
LABEL_POINTS = {"CONFIDENTIAL": 20, "RESTRICTED": 35}
DESTRUCTIVE_PREFIXES = ("delete_", "drop_", "refund", "issue_refund", "transfer_", "wipe_")


def classify_destination(req: ActionRequest, settings: Settings) -> tuple[str, bool]:
    """Return (scope, unusual). scope is 'internal' or 'external'.

    Recipients found in destination or arguments['to'|'cc'|'bcc'] are checked
    against the internal email domains. URLs are checked against an allowlist.
    """
    internal = {d.lower() for d in settings.internal_email_domains}
    recipients: list[str] = []
    for key in ("to", "cc", "bcc"):
        val = req.arguments.get(key)
        if isinstance(val, str):
            recipients += EMAIL_RE.findall(val)
        elif isinstance(val, list):
            recipients += [r for v in val if isinstance(v, str) for r in EMAIL_RE.findall(v)]
    recipients += EMAIL_RE.findall(req.destination)
    if any(r.split("@", 1)[1].lower() not in internal for r in recipients):
        return "external", False

    dest = (req.destination or "internal").strip().lower()
    if dest in ("", "internal"):
        return "internal", False
    if dest == "external":
        return "external", False
    if dest.startswith(("http://", "https://")):
        host = (urlparse(dest).hostname or "").lower()
        if host in {h.lower() for h in settings.allowed_destination_hosts}:
            return "internal", False
        return "external", True
    if recipients:  # destination was an internal email address
        return "internal", False
    return "external", True  # anything we don't recognise is treated as external + unusual


def score(req: ActionRequest, tool: dict, findings: list[dict], settings: Settings,
          scope: str, unusual: bool) -> tuple[int, str, list[RiskReason]]:
    reasons: list[RiskReason] = []
    sens = tool.get("sensitivity", "MEDIUM")
    reasons.append(RiskReason("tool_sensitivity", SENSITIVITY_POINTS.get(sens, 25),
                              f"Tool '{tool['name']}' has {sens} sensitivity"))
    if tool.get("destructive") or tool["name"].startswith(DESTRUCTIVE_PREFIXES):
        reasons.append(RiskReason("destructive_action", 30, "Action can change or remove data irreversibly"))
    if scope == "external":
        reasons.append(RiskReason("external_recipient", 25, "Data would leave the organisation"))
    if unusual:
        reasons.append(RiskReason("unusual_destination", 15, f"Destination '{req.destination}' is not on the allowlist"))
    labels = set(req.data_labels)
    for label, pts in LABEL_POINTS.items():
        if label in labels:
            reasons.append(RiskReason("data_label", pts, f"Request carries {label} data"))
    pii_types = sorted({f["type"] for f in findings if f["type"] != "secret"})
    if pii_types:
        reasons.append(RiskReason("personal_data", 15, f"Personal data detected: {', '.join(pii_types)}"))
    if any(f["type"] == "secret" for f in findings):
        reasons.append(RiskReason("secret_detected", 40, "A credential / API-key pattern was detected"))

    total = min(100, sum(r.points for r in reasons))
    if total >= settings.risk_high_threshold:
        level = "HIGH"
    elif total >= settings.risk_medium_threshold:
        level = "MEDIUM"
    else:
        level = "LOW"
    return total, level, reasons
