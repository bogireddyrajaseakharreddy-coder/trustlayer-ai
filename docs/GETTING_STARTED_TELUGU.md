# TrustLayer AI — Telugu lo start cheyyadam (Roman Telugu)

## 1. Laptop lo run cheyyi

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows lo: .venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example .env
```

`.env` file open chesi rendu keys pettu:

```
TRUSTLAYER_ADMIN_KEY=<python -c "import secrets; print(secrets.token_urlsafe(32))" output>
TRUSTLAYER_REVIEWER_KEYS=alice:<inkoka random key>
```

Tarvata:

```bash
pytest -q                                        # anni tests pass avvali
uvicorn app.main:create_app --factory --reload
```

Browser lo http://localhost:8000/ open chesi admin key tho login avvu.
Server first time start ayinappudu terminal lo demo agent `agent_id` mariyu key okkasari maatrame chupistundhi. Vaatini save cheskondi.

## 2. Demo chupinchu

```bash
python examples/demo_agent.py --url http://localhost:8000 --agent-id agt_... --key tl_agent_...
```

* read_customer / create_case → **ALLOW** (execute avtundhi)
* external customer ki confidential email → **REQUIRE_APPROVAL** (approve chesedaaka email vellaledhu)
* API key unna email → **DENY**
* delete_customer → **DENY** (tool disabled)

Dashboard lo *Approvals* tab ki velli approve cheyyi. Status `EXECUTED` ga maaruthundhi.
Approve cheyyakamundhu policy maaristhe, aa paatha approval **STALE** avtundhi. Idhi security ki chaala important point.

## 3. Next steps (blueprint order lo)

1. GitHub lo `trustlayer-ai` public repo create chesi push cheyyi (`.env` file ni commit cheyyakandi).
2. 2–3 minute demo video record cheyyi: allow, deny, approval flows.
3. Salesforce Developer org lo `salesforce/README.md` steps follow avvu.
4. `docs/evidence/` folders lo dated test reports mariyu screenshots save cheyyi.
5. Real numbers maatrame record cheyyi. Users, awards, impact ni ekkuva cheppakandi.

Gurthunchukondi: ee project Global Talent visa ki guarantee kaadhu. Idhi honest ga build chesina evidence maatrame.
