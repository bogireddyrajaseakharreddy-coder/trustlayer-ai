# API (v1)

Every endpoint except `/health`, `/version` and `/` needs the header `X-API-Key`.
FastAPI also serves interactive docs at `/docs`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | /health, /version | public | Liveness and version |
| POST | /v1/actions | agent | Submit a proposed tool action |
| GET | /v1/agent/actions/{id} | agent (own) | Status of your own request |
| POST | /v1/agent/actions/{id}/consume | agent (own) | One-time use of an AUTHORISED decision; returns `approved_arguments` |
| GET | /v1/actions | reviewer | List, with filters `agent_id, tool_name, decision, status, date_from, date_to, limit` |
| GET | /v1/actions/{id} | reviewer | Detail with approvals and audit trail |
| GET | /v1/approvals?status=PENDING | reviewer | Approval queue |
| POST | /v1/approvals/{id}/approve | reviewer | `{"reason": "..."}`; re-checks policy, then executes |
| POST | /v1/approvals/{id}/reject | reviewer | `{"reason": "..."}` (required) |
| GET | /v1/stats, /v1/audit, /v1/whoami | reviewer | Dashboard data |
| GET/POST/PATCH | /v1/agents | admin (GET: reviewer) | Register an agent (returns its key once); enable or disable |
| GET/POST/PATCH | /v1/tools | admin (GET: reviewer) | Tool registry |
| GET/POST/PATCH | /v1/policies, GET /v1/policies/{id}/history | admin (GET: reviewer) | Policies with validation and history |

## Action request

```json
{
  "agent_id": "agt_...",
  "tool_name": "send_email",
  "resource": "CUST-001",
  "arguments": {"to": "ailsa@example.com", "subject": "Statement"},
  "destination": "external",
  "data_labels": ["CONFIDENTIAL"]
}
```

`destination`: `internal`, `external`, an email address, or a URL (checked against the allowlist).
`data_labels`: `PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED`.

## Decision response

```json
{
  "request_id": "req_...", "decision": "REQUIRE_APPROVAL", "status": "PENDING_APPROVAL",
  "risk_score": 85, "risk_level": "HIGH",
  "risk_reasons": [{"factor": "external_recipient", "points": 25, "detail": "Data would leave the organisation"}],
  "matched_policy": "approve-high-risk", "policy_version": 6,
  "reason": "High-risk actions need a human reviewer (...)",
  "pii_findings": [{"type": "email", "path": "$.arguments.to", "masked": "a***@example.com"}],
  "approval_id": "apr_...", "expires_at": 1766150000.0
}
```

Statuses: `EXECUTED, DENIED, PENDING_APPROVAL, REJECTED, EXPIRED, STALE_APPROVAL, EXECUTION_FAILED, AUTHORISED, CONSUMED`.

## Policy rule

```json
{"description": "Emails to external recipients need a human reviewer",
 "match": {"tools": ["send_email"], "destinations": ["external"]},
 "effect": "REQUIRE_APPROVAL"}
```

Match keys (all optional; all present keys must match): `tools, roles, agents, destinations, data_labels_any,
min_risk, max_risk, contains_pii, contains_secret`.
