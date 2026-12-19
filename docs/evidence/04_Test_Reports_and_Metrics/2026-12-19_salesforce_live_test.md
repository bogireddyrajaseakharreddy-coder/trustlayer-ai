# Salesforce live test: 19 December 2026

**Environment:** personal Salesforce Developer Edition org, synthetic data only. TrustLayer backend on a MacBook Air, exposed through a Cloudflare quick tunnel. Keys were held in External Credentials and `backend/.env`, never in source.

## Backend

| Check | Result |
|---|---|
| `pytest -q` (FastAPI 0.168.3, macOS) | **51 passed** |
| Demo agent, in-process | 5 decisions: 2 ALLOW, 1 REQUIRE_APPROVAL (risk 85), 2 DENY; outbox 0 → 1 only after approval; 16 audit events |
| Demo agent over HTTP | Same decisions as in-process |
| Dashboard approval | `POST /v1/approvals/{id}/approve` → 200 |

## Salesforce deploys

| Deploy | Components | Result |
|---|---|---|
| `0Afg500000HvFzpCAF` | Apex client, actions, tests, credentials, label | Succeeded |
| `0Afg500000HvIZVCA3` | Console controller and test, LWC, reviewer credentials, tab, permission set | Succeeded |
| `0Afg500000HvJ5lCAF` | Redesigned LWC, `TrustLayer_App`, permission set, Admin profile default app | Succeeded |
| `0Afg500000HvJ2YCAV` | Named Credential URLs | Succeeded |
| `0Afg500000HvKTFCA3` | Filterable console with record detail, controller limit 200 | Succeeded |

## Apex tests

| Class | Result |
|---|---|
| `TrustLayerClientTest` | **8 / 8 passed** (run with `--synchronous`) |
| `TrustLayerConsoleControllerTest` | **6 / 6 passed**, `TrustLayerConsoleController` coverage **96%** (43 / 45 lines) |

## Live end-to-end flow

| Step | TrustLayer | Salesforce |
|---|---|---|
| Create Case through TrustLayer | `ALLOW`, policy `allow-salesforce-tools`, risk 10 | Case `500g500001JiLuvAAF` created |
| Request refund of 120 | `REQUIRE_APPROVAL`, risk 90, status `PENDING_APPROVAL` | `completeRefund` returned `null`: nothing created |
| Reviewer approves | Status `AUTHORISED` | |
| `completeRefund` | `consume` → `CONSUMED`, approved arguments returned | Task `00Tg5000046hjlxEAA`, subject *Refund approved via TrustLayer: 120*, linked to the Case |
| `completeRefund` again | Already consumed | Returned `null`: **replay blocked** |

The Task was verified with a SOQL query on `Task` (`Subject`, `WhatId`).

## Fail-closed check

With an empty `ApiKey` parameter on the External Credential, the callout got HTTP 401 and the Apex client returned DENY. No record was created.

## Clean-up after testing

- The tunnel was stopped.
- Every agent used in the test was disabled in TrustLayer.
- Admin and reviewer keys that were exposed during setup are to be rotated before the next public tunnel (see `SECURITY.md`).
