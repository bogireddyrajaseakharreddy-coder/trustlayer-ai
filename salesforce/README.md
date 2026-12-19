# TrustLayer × Salesforce (Developer org only)

> Use a **personal Developer org** and synthetic data only. Do not connect this to an employer or client org
> without explicit written permission.

## What's here

| File | Purpose |
|---|---|
| `TrustLayerClient.cls` | Callouts to `callout:TrustLayer` (`evaluate`, `getStatus`, `consume`). Any error **fails closed** (DENY) |
| `TrustLayerCaseAction.cls` | Invocable **Create Case through TrustLayer** for Flow or an Agentforce action. Creates the Case only if the decision is ALLOW and `consume` succeeds |
| `TrustLayerRefundAction.cls` | Sensitive demo: `requestRefund` → reviewer approves in the dashboard → `completeRefund` records a Task using the **approved** amount |
| `TrustLayerClientTest.cls` | Mocked tests: allow, deny, pending, HTTP 500, callout exception, refund |
| `namedCredentials/`, `externalCredentials/` | Named Credential that sends `X-API-Key` from an External Credential. No secret in source |
| `labels/` | `TrustLayer_Agent_Id` (set it to your Salesforce agent's id) |
| `TrustLayerConsoleController.cls` + `lwc/trustLayerConsole` | The **TrustLayer** tab: filter tabs, record list, record detail, approve / reject |
| `TrustLayerConsoleControllerTest.cls` | 6 mocked tests (96% coverage) |
| `applications/TrustLayer_App` | Lightning app with TrustLayer and Cases tabs |
| `profiles/Admin` | Makes `TrustLayer_App` the default app for System Administrators |
| `permissionsets/TrustLayer_Console` | App, tab, Apex and credential-principal access |
| `TrustLayerReviewer` credentials | Reviewer key used by the TrustLayer tab |

## Setup

Full walkthrough with troubleshooting: [../docs/salesforce_setup.md](../docs/salesforce_setup.md)


1. Run TrustLayer somewhere Salesforce can reach over **HTTPS**, for example a small cloud host, or a tunnel for a demo.
2. In the dashboard → *Agents & tools* → register an agent with role **`salesforce`**. Copy the id and the one-time key.
3. Edit `TrustLayer.namedCredential-meta.xml` and replace the URL. Set the `TrustLayer_Agent_Id` label value.
4. Deploy: `sf project deploy start -d force-app -o <your-dev-org>`
5. Setup → Named Credentials → External Credentials → **TrustLayer** → Principal **TrustLayerAgent** →
   add an authentication parameter `ApiKey` with the agent key.
6. Give your user access to that principal through a Permission Set (*External Credential Principal Access*).
7. Run tests: `sf apex run test -n TrustLayerClientTest,TrustLayerConsoleControllerTest -o <your-dev-org> -r human --synchronous`

If the credential metadata fails to deploy (its shape varies between API versions), create the External Credential
(Custom protocol) and Named Credential in Setup by hand with the same names. The Apex code doesn't change.

## Demo script

* Flow or anonymous Apex: create a case with a short subject → `CREATED` (TrustLayer: ALLOW → AUTHORISED → CONSUMED).
* `TrustLayerRefundAction.requestRefund(caseId, 120, 'ORD-1')` → `PENDING_APPROVAL`, and nothing changes in Salesforce.
* Approve in the TrustLayer dashboard, then `completeRefund(requestId)` → a Task appears with the approved amount.
* Call `completeRefund` a second time → returns `null` because the authorisation was already consumed.

## Integration boundary and known limitations

* For caller-executed tools, **enforcement lives in this Apex code**. Other code in the org with DML access can still
  create Cases directly. TrustLayer governs the agent's path, not the whole org.
* Deployed and tested in a Developer Edition org on 19 December 2026 (API 62.0). See
  [../docs/evidence/04_Test_Reports_and_Metrics/2026-12-19_salesforce_live_test.md](../docs/evidence/04_Test_Reports_and_Metrics/2026-12-19_salesforce_live_test.md).
