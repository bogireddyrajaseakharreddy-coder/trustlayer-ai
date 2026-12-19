<div align="center">

# 🛡️ TrustLayer AI

**An auditable policy gateway for AI-agent tool calls.**
Every action an AI agent wants to take is checked *before* it runs: allowed, denied, or sent to a human for approval, and every step is written to an append-only audit log.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-store-003B57?logo=sqlite&logoColor=white)
![Salesforce](https://img.shields.io/badge/Salesforce-Apex%20%2B%20LWC-00A1E0?logo=salesforce&logoColor=white)
![Tests](https://img.shields.io/badge/backend%20tests-51%20passing-22c55e)
![Apex tests](https://img.shields.io/badge/Apex%20tests-14%20passing-22c55e)

</div>

![TrustLayer architecture](docs/screenshots/architecture.png)

---

## Contents

- [Why TrustLayer](#why-trustlayer)
- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [How a decision is made](#how-a-decision-is-made)
- [Salesforce integration](#salesforce-integration)
- [Security properties](#security-properties)
- [Verified results](#verified-results)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [Limitations](#limitations)
- [Roadmap](#roadmap)

---

## Why TrustLayer

AI agents now create cases, send emails, issue refunds and read customer data. One bad prompt, a prompt injection, or a buggy tool call can leak data or move money.

TrustLayer sits **between the agent and its tools**. The agent asks *"may I do this?"* and gets one of three answers:

| Decision | Meaning | Example |
|---|---|---|
| ✅ `ALLOW` | Safe. The tool runs, or the caller gets a one-time authorisation | Create a low-priority support Case (risk 10) |
| ⏳ `REQUIRE_APPROVAL` | Risky. Nothing runs until a human reviewer approves | Issue a £120 refund (risk 90) |
| ❌ `DENY` | Not allowed. Nothing runs and the reason is recorded | Email that contains an API key (risk 100) |

## What it does

- **Policy engine**: deterministic JSON rules. The most restrictive match wins (`DENY > REQUIRE_APPROVAL > ALLOW`) and **no match means DENY**.
- **Explainable risk score (0–100)**: tool sensitivity, destructive actions, external recipients, unusual destinations, data labels, personal data, secrets. Every point has a written reason.
- **PII and secret detection**: emails, phone numbers and credential patterns are masked before anything is stored. A request containing a secret is denied.
- **Human approvals**: approvals expire, are re-checked against the current policies at execution time, and become `STALE_APPROVAL` if the policies changed.
- **Append-only audit log**: database triggers block UPDATE and DELETE on audit events.
- **One-time authorisation for caller-executed tools**: Salesforce gets `AUTHORISED`, then performs an atomic `consume` and acts on the *approved* arguments, so the same approval can't be used twice.
- **Web dashboard**: overview, approvals, policies, agents and tools, audit log.
- **Salesforce app**: Apex actions behind Named Credentials, plus a **TrustLayer** Lightning app where reviewers see decisions and approve or reject inside Salesforce.

## Screenshots

### Web dashboard

| Overview | Request detail and audit trail |
|---|---|
| ![Overview](docs/screenshots/01_overview.png) | ![Request detail](docs/screenshots/06_request_detail.png) |

| Approvals | Agents and tools |
|---|---|
| ![Approvals](docs/screenshots/02_approvals.png) | ![Agents and tools](docs/screenshots/04_agents_tools.png) |

| Policies | Audit log |
|---|---|
| ![Policies](docs/screenshots/03_policies.png) | ![Audit log](docs/screenshots/05_audit.png) |

### Salesforce TrustLayer app (Lightning Web Component)

Click a filter tab to list those records, and click any row to open the full record.

| All requests | Pending approvals |
|---|---|
| ![All requests](docs/screenshots/10_salesforce_all.png) | ![Pending approvals](docs/screenshots/12_salesforce_pending.png) |

| Record detail | Denied filter |
|---|---|
| ![Record detail](docs/screenshots/13_salesforce_record_detail.png) | ![Denied](docs/screenshots/11_salesforce_denied.png) |

> All screenshots use synthetic demo data. The dashboard images come from the running backend. The Salesforce images are rendered from the component's own stylesheet with the same demo data; see [docs/screenshots/README.md](docs/screenshots/README.md).

## Quick start

**Needs:** Python 3.12+.

```bash
git clone https://github.com/<your-username>/trustlayer-ai.git
cd trustlayer-ai/backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example .env       # then fill in the keys (see below)
pytest -q                     # 51 tests
uvicorn app.main:create_app --factory --reload
```

Generate keys for `.env`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

| URL | What |
|---|---|
| http://localhost:8000/ | Dashboard (sign in with the admin or reviewer key) |
| http://localhost:8000/docs | Interactive API docs |

Run the demo agent (5 requests: 2 ALLOW, 1 REQUIRE_APPROVAL, 2 DENY):

```bash
python examples/demo_agent.py                       # in-process, no server needed
python examples/demo_agent.py --url http://localhost:8000 --agent-id agt_... --key tl_agent_...
```

Submit an action yourself:

```bash
curl -X POST http://localhost:8000/v1/actions \
  -H "X-API-Key: $AGENT_KEY" -H "Content-Type: application/json" \
  -d '{"agent_id":"agt_...","tool_name":"create_case","resource":"CUST-001",
       "arguments":{"subject":"Login issue"},"destination":"internal"}'
```

## How a decision is made

1. **Authenticate** the agent key, then apply the rate limit and body size limit.
2. **Hard checks**: unknown or disabled agent or tool → `DENY`.
3. **Sensitive-data scan**: emails, phone numbers, API keys and credentials, masked before storage.
4. **Risk score**:

   | Factor | Points |
   |---|---|
   | Tool sensitivity LOW / MEDIUM / HIGH | 10 / 25 / 40 |
   | Destructive action | +30 |
   | External recipient | +25 |
   | Unusual destination | +15 |
   | CONFIDENTIAL / RESTRICTED data | +20 / +35 |
   | Personal data | +15 |
   | Secret detected | +40 |

   Levels: under 30 is LOW, 30–59 MEDIUM, 60 and above HIGH.
5. **Policies**: every enabled matching policy is collected and the most restrictive effect wins; ties go to the higher priority.

| Default policy | Effect | Priority |
|---|---|---|
| `deny-secrets` | DENY | 1000 |
| `deny-restricted-external` | DENY | 900 |
| `approve-high-risk` (risk ≥ 60) | REQUIRE_APPROVAL | 500 |
| `approve-external-email` | REQUIRE_APPROVAL | 400 |
| `allow-support-tools` | ALLOW | 100 |
| `allow-salesforce-tools` | ALLOW | 100 |

## Salesforce integration

The `salesforce/` folder is an SFDX project:

| Component | Purpose |
|---|---|
| `TrustLayerClient` | Callouts to `callout:TrustLayer`; any error **fails closed** |
| `TrustLayerCaseAction` | Invocable *Create Case through TrustLayer* for Flow or Agentforce |
| `TrustLayerRefundAction` | `requestRefund` → reviewer approves → `completeRefund` records a Task with the **approved** amount |
| `TrustLayerConsoleController` + `trustLayerConsole` LWC | The **TrustLayer** tab: filter tabs, record list, record detail, approve or reject with a reason |
| `TrustLayer_App` | Lightning app (TrustLayer + Cases tabs), default app for the System Administrator profile |
| Named and External Credentials | `TrustLayer` (agent key) and `TrustLayerReviewer` (reviewer key). No secret lives in source |
| `TrustLayer_Console` permission set | App, tab, Apex class and credential-principal access |

Full step-by-step guide: **[docs/salesforce_setup.md](docs/salesforce_setup.md)**.

## Security properties

Each one has a test in `backend/tests/test_security_checklist.py`.

- Denied and pending actions never execute. Approvals expire (15 minutes by default).
- An approval is re-evaluated right before execution, and changed policies make it stale.
- Database or engine errors fail closed.
- PII is masked in stored requests, results and audit events. Secrets are never stored.
- API-key auth on every protected endpoint, with roles `agent`, `reviewer` and `admin`. Agent keys are stored as SHA-256 hashes.
- Rate limiting, request size limit, input validation and generic error messages.
- The audit table is append-only at the database level.

See [SECURITY.md](SECURITY.md) for key handling and how to report a problem.

## Verified results

Recorded on 19 December 2026 against a personal Salesforce Developer Edition org with synthetic data. Details: [docs/evidence/04_Test_Reports_and_Metrics/2026-12-19_salesforce_live_test.md](docs/evidence/04_Test_Reports_and_Metrics/2026-12-19_salesforce_live_test.md).

| Check | Result |
|---|---|
| Backend test suite (`pytest`) | 51 passed |
| `TrustLayerClientTest` (Apex) | 8 / 8 passed |
| `TrustLayerConsoleControllerTest` (Apex) | 6 / 6 passed, 96% coverage |
| Live Case through TrustLayer | `ALLOW` (risk 10) → Case created |
| Live refund £120 | `REQUIRE_APPROVAL` (risk 90); nothing created before approval |
| After reviewer approval | Task created with the approved amount |
| Second `completeRefund` call | Blocked: the authorisation was already consumed |

## Project layout

```
backend/
  app/main.py                FastAPI app (factory: create_app)
  app/policy_engine/         deterministic engine + default_policies.json
  app/security/              PII scan and mask, API-key auth and roles
  app/services/              gateway, risk scoring, seed data
  app/db/store.py            SQLite store, migrations, append-only audit
  app/tools/registry.py      fake tools on synthetic data
  app/static/dashboard.html  dashboard (no build step)
  tests/                     pytest suite (51 tests)
examples/demo_agent.py       demo agent (in-process or HTTP)
salesforce/                  SFDX project: Apex, LWC, app, credentials, permission set
docs/                        architecture, threat model, API, Salesforce guide, evidence, screenshots
```

## Documentation

| Document | What's inside |
|---|---|
| [docs/problem_statement.md](docs/problem_statement.md) | The problem and who it is for |
| [docs/architecture.md](docs/architecture.md) | Components, data flow, design decisions |
| [docs/api.md](docs/api.md) | Every endpoint with examples |
| [docs/threat_model.md](docs/threat_model.md) | Threats, mitigations, residual risk |
| [docs/salesforce_setup.md](docs/salesforce_setup.md) | Deploy to a Developer org, credentials, app, troubleshooting |
| [docs/GETTING_STARTED_TELUGU.md](docs/GETTING_STARTED_TELUGU.md) | Step-by-step guide in Telugu |
| [docs/TrustLayer_AI_Project_Blueprint_Telugu_Guide.pdf](docs/TrustLayer_AI_Project_Blueprint_Telugu_Guide.pdf) | Original project blueprint (PDF) |
| [SECURITY.md](SECURITY.md) | Key handling and reporting |
| [CHANGELOG.md](CHANGELOG.md) | What changed and when |

## Limitations

- Detection is regex-based. It can miss data that doesn't match a pattern and can flag false positives. It is not a DLP product.
- Protection holds only if agents **cannot reach tools except through TrustLayer**. In Salesforce, other code with DML access can still create records directly.
- SQLite and the in-memory rate limiter suit a single instance. Use PostgreSQL and a shared limiter to scale.
- Admin and reviewer keys come from environment variables. SSO / OIDC is future work.
- A quick Cloudflare tunnel URL changes on every restart. For an always-on setup, host the backend with a fixed HTTPS URL.
- No LLM takes part in decisions.

## Roadmap

- [ ] Cloud hosting with a fixed URL and persistent database
- [ ] PostgreSQL store and shared rate limiter
- [ ] SSO / OIDC for reviewers
- [ ] Policy editor with dry-run against past requests
- [ ] Agentforce action examples
- [ ] Labelled test set to measure false positive and false negative rates

## Author

**Bogireddy Rajaseakhar Reddy**, Salesforce Developer, Glasgow, UK.

## License

[MIT](LICENSE)
