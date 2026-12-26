# Changelog

## Unreleased

- Light, quieter web dashboard and Salesforce tab. Red and amber mark only denied and waiting requests.
- Long audit details now wrap inside the table.
- New screenshots. The architecture picture is now a diagram in the README.

## 2026-12-19

### Added
- Policy gateway backend: FastAPI API, deterministic policy engine, explainable risk scoring, PII and secret masking, human approvals with expiry and re-check, append-only audit log, SQLite store with migrations.
- Caller-executed tools with a one-time `consume` step (`AUTHORISED` → `CONSUMED`).
- Web dashboard: overview, approvals, policies, agents and tools, audit log.
- Demo agent (in-process and HTTP).
- Salesforce SFDX project: `TrustLayerClient`, `TrustLayerCaseAction`, `TrustLayerRefundAction`, Named and External Credentials.
- Salesforce **TrustLayer** app: `trustLayerConsole` LWC with filter tabs, record list, record detail and approve / reject; `TrustLayerConsoleController`; `TrustLayer_Console` permission set; default app for System Administrators.
- Apex tests: 14 in total, 96% coverage on the console controller.
- Documentation: README with screenshots, Salesforce setup guide, security policy, live test evidence.

### Verified
- 51 backend tests passing.
- Live Developer org flow: Case allowed, refund held for approval, Task created only after approval, replay blocked.
