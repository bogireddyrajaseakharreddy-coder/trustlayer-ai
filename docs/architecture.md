# Architecture

```mermaid
%%{init: {"theme":"neutral"}}%%
flowchart LR
    A[AI agent] -->|POST /v1/actions + X-API-Key| G[TrustLayer API]
    G --> AU[Authenticate + role check]
    AU --> V[Input validation]
    V --> E[Policy engine]
    E --> R[Risk + PII checks]
    R --> D{Decision}
    D -->|ALLOW| T[Tool adapter executes<br/>or caller gets one-time authorisation]
    D -->|REQUIRE_APPROVAL| Q[Approval queue]
    D -->|DENY| X[Refused]
    Q -->|reviewer approves| RC[Re-check policy] --> T
    Q -->|reject / expire| X
    T & X & Q --> L[(Audit events)]
```

| Layer | Technology (v1) | Responsibility |
|---|---|---|
| Dashboard | Static HTML + vanilla JS | Stats, events with filters, detail, approvals, policies, registry, audit |
| API | Python + FastAPI | Auth, validation, rate and size limits, HTTP mapping |
| Gateway service | `app/services/gateway.py` | Only path to tools; submit, approve, reject, expire, consume |
| Policy engine | `app/policy_engine/engine.py` | Deterministic ALLOW / DENY / REQUIRE_APPROVAL with explanation |
| Risk and PII | `app/services/risk.py`, `app/security/pii.py` | Explainable score, masking |
| Store | SQLite (stdlib) with migrations | Agents, tools, policies and history, requests, approvals, audit |
| Salesforce | Apex + Named Credential | Policy check before Case creation and refunds |

## Key design decisions

1. **Most restrictive wins**, then priority. This is easier to reason about than "first match wins": adding an
   ALLOW policy can never weaken an existing DENY.
2. **Default deny.** Unknown agent, unknown tool, unknown label, no matching policy, or an internal error all lead to DENY.
3. **Policy-set version.** Every policy change bumps a global counter. An approval records the version it was
   requested under. At execution the request is re-evaluated, and an approval given under an older version is treated as stale.
4. **Data minimisation.** Only masked arguments are stored long-term. The original payload exists only while an approval is
   pending, so the approved action can run, and it is wiped on approve, reject or expiry.
5. **Caller-executed tools** (Salesforce): TrustLayer can't run the operation itself, so it issues a one-time
   authorisation. `consume` is an atomic compare-and-set (AUTHORISED → CONSUMED), and it returns the approved
   arguments for the caller to use.
6. **Storage is behind one class** (`Store`). Moving to PostgreSQL means re-implementing that class, not the engine.

## Data model

`agents`, `tools`, `policies`, `policy_history`, `meta(policy_set_version)`, `action_requests`, `approvals`,
`audit_events` (append-only triggers), and `schema_migrations`.
