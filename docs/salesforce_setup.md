# Salesforce setup guide

This guide deploys TrustLayer into a **personal Salesforce Developer Edition org** and connects it to a running TrustLayer backend.

> Use a personal Developer org and synthetic data only. Do not connect this to an employer or client org without written permission.

## 1. What gets deployed

| Type | Name | Purpose |
|---|---|---|
| Apex class | `TrustLayerClient` | `evaluate`, `getStatus`, `consume` over `callout:TrustLayer`; fails closed |
| Apex class | `TrustLayerCaseAction` | Invocable action: create a Case only after TrustLayer allows it |
| Apex class | `TrustLayerRefundAction` | `requestRefund` and `completeRefund` (uses the approved arguments) |
| Apex class | `TrustLayerConsoleController` | Reads stats, requests and pending approvals; approves or rejects |
| Apex tests | `TrustLayerClientTest`, `TrustLayerConsoleControllerTest` | Mocked callouts, 14 tests |
| LWC | `trustLayerConsole` | The TrustLayer tab UI |
| Custom tab | `TrustLayer` | Hosts the LWC |
| Lightning app | `TrustLayer_App` | TrustLayer and Cases tabs, indigo header |
| Profile | `Admin` (partial) | Makes `TrustLayer_App` the default app for System Administrators |
| Permission set | `TrustLayer_Console` | App, tab, Apex and credential-principal access |
| External Credential | `TrustLayer` (principal `TrustLayerAgent`) | Holds the **agent** key |
| External Credential | `TrustLayerReviewer` (principal `Reviewer`) | Holds the **reviewer** key |
| Named Credential | `TrustLayer`, `TrustLayerReviewer` | HTTPS URL of the backend; send `X-API-Key` from the External Credential |
| Custom label | `TrustLayer_Agent_Id` | The id of the Salesforce agent registered in TrustLayer |

## 2. Prerequisites

- Salesforce CLI (`sf --version`)
- A Developer Edition org, authorised once:

  ```bash
  sf org login web --alias trustlayer-dev
  sf config set target-org trustlayer-dev --global
  ```

- The TrustLayer backend running and reachable over **HTTPS** (see step 3)

## 3. Give the backend an HTTPS URL

Salesforce can't call `localhost`. Pick one:

| Option | Fixed URL | Needs your laptop on | Good for |
|---|---|---|---|
| Cloudflare quick tunnel | No, changes on every restart | Yes | Short demos |
| Named Cloudflare tunnel + your domain | Yes | Yes | Longer demos |
| Cloud host (Render, Railway, Fly.io) | Yes | No | Always on |

Quick tunnel:

```bash
# terminal 1
cd backend && source .venv/bin/activate
uvicorn app.main:create_app --factory --reload

# terminal 2
cloudflared tunnel --url http://localhost:8000
```

Copy the `https://<words>.trycloudflare.com` URL it prints.

## 4. Register a Salesforce agent in TrustLayer

Dashboard → **Agents & tools** → register an agent with role **`salesforce`**. Copy the agent id and the key; **the key is shown only once**.

Or with the admin key:

```bash
curl -s -X POST "$TRUSTLAYER_URL/v1/agents" \
  -H "X-API-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"salesforce-agent","role":"salesforce"}'
```

## 5. Point the metadata at your backend

```bash
cd salesforce/force-app/main/default
# replace OLD_URL with whatever is in the files now
sed -i '' 's#https://OLD_URL#https://YOUR-URL#' namedCredentials/*.xml     # macOS
```

Set the label value in `labels/CustomLabels.labels-meta.xml` to your agent id (`agt_...`).

## 6. Deploy and run the tests

```bash
cd salesforce
sf project deploy start -d force-app -o trustlayer-dev
sf apex run test -n TrustLayerClientTest,TrustLayerConsoleControllerTest -o trustlayer-dev -r human --synchronous
sf org assign permset -n TrustLayer_Console -o trustlayer-dev
```

Deploys in Developer orgs can sit in the queue for 5–10 minutes. Check **Setup → Deployment Status**.

## 7. Put the keys into Salesforce (never into source)

Setup → **Named Credentials** → **External Credentials** tab:

| External Credential | Principal | Parameter name | Value |
|---|---|---|---|
| TrustLayer | TrustLayerAgent | `ApiKey` | the **agent** key from step 4 |
| TrustLayer Reviewer | Reviewer | `ApiKey` | a **reviewer** key from `backend/.env` (`TRUSTLAYER_REVIEWER_KEYS=name:key`, take the part after the colon) |

Open the External Credential → **Principals** → row menu → **Edit** → **Add** parameter → **Save**.

## 8. Open the app

App Launcher → **TrustLayer**. System Administrators get it as their default app.

- The status pill shows **Live** when the backend answers and **Offline** otherwise.
- Click **All / Allowed / Denied / Pending / Executed** to list those records.
- Click a row to open the full record: agent, tool, resource, labels, policy, masked input, reason and risk factors.
- Under **Pending**, approve, or type a reason and reject. Salesforce appends `[via Salesforce by <your name>]` to the reason.

## 9. Try the flows (Anonymous Apex)

```apex
// ALLOW: a Case is created
TrustLayerCaseAction.Input i = new TrustLayerCaseAction.Input();
i.subject = 'Live TrustLayer test';
TrustLayerCaseAction.Output o = TrustLayerCaseAction.createCases(new List<TrustLayerCaseAction.Input>{ i })[0];
System.debug(o.outcome + ' ' + o.caseId);
```

```apex
// REQUIRE_APPROVAL: nothing happens in Salesforce yet
Id caseId = [SELECT Id FROM Case ORDER BY CreatedDate DESC LIMIT 1].Id;
TrustLayerRefundAction.RefundRequest rr = TrustLayerRefundAction.requestRefund(caseId, 120, 'ORD-1');
System.debug(rr);   // status PENDING_APPROVAL and the req_... id
```

Approve it in the TrustLayer tab, then:

```apex
System.debug(TrustLayerRefundAction.completeRefund('req_...'));   // Task id
System.debug(TrustLayerRefundAction.completeRefund('req_...'));   // null, already consumed
```

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Tab shows **Offline** | Backend or tunnel stopped, or the URL changed | Start both, update the two Named Credential URLs, redeploy, press Refresh |
| `TrustLayer returned HTTP 401` | Missing or wrong `ApiKey` parameter | Parameter name must be exactly `ApiKey`; value is the key only, no spaces |
| Every agent call returns DENY | The agent is disabled, or the key was rotated | Register a new agent, update the key and the label |
| Deploy stuck in **Pending** | Developer org queue | Wait; check Setup → Deployment Status |
| `isNavAutomaticDisplayDisabled` deploy error | Element not valid for this app type | Remove it from the `.app-meta.xml` |
| Apex tests queued for a long time | Async test queue | Add `--synchronous` |

## Integration boundary

For caller-executed tools, enforcement lives in the Apex code. Other code in the org with DML access can still create records directly. TrustLayer governs the agent's path, not the whole org.
