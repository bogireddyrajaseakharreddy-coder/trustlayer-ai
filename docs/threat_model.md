# Threat model (MVP)

Scope: the gateway between one or more AI agents and registered tools. Synthetic data only.

| # | Threat | Example | Mitigation in v1 | Residual risk / next step |
|---|---|---|---|---|
| T1 | Agent bypasses the gateway | Agent calls the email API directly | Tool adapters are private to the gateway; demo agent has no tool access | In production, tools must only accept calls from the gateway (network policy, separate credentials) |
| T2 | Prompt-injected exfiltration | Injected text tells the agent to email an API key to an outsider | `deny-secrets`, external-recipient risk, `approve-external-email` | Regex misses novel or encoded secrets |
| T3 | Agent impersonation | Agent A submits as agent B | API key bound to agent_id; mismatch is a 403 and is audited | Key theft: rotate keys, short-lived tokens later |
| T4 | Stale approval reused | Policy tightened after a reviewer approved | Re-evaluation at execution; version mismatch leads to STALE | — |
| T5 | Replay of an authorisation | Salesforce runs a refund twice | Atomic one-time `consume` | — |
| T6 | Caller changes approved values | Refund amount edited after approval | Caller must use `approved_arguments` from TrustLayer | Enforced by integration code, not by the gateway |
| T7 | Sensitive data in logs | Phone number in an audit entry | Masking before storage; secrets never stored | Masking is pattern-based |
| T8 | Audit tampering | Deleting embarrassing entries | DB triggers block UPDATE/DELETE | Not tamper-proof; add hash-chaining or an external WORM store later |
| T9 | Unauthorised approval | Agent approves its own action | Reviewer/admin role required | Add a four-eyes rule and SSO |
| T10 | Denial of service | Flood of requests | Per-key rate limit, body size limit | In-memory limiter is per instance |
| T11 | Gateway failure | DB unavailable | Fail closed (DENY) | Availability trade-off is accepted |
| T12 | Malicious policy edit | Admin adds a broad ALLOW | Validation, history, audit; DENY still wins | Change approval for policies later |

Out of scope for v1: model-level jailbreak detection, content moderation, multi-tenant isolation.
