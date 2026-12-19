"""HTTP-level tests. Need `pip install -r requirements.txt` (fastapi + httpx)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.db.store import Store  # noqa: E402
from app.main import create_app  # noqa: E402

ADMIN = {"X-API-Key": "admin-test-key"}
REVIEWER = {"X-API-Key": "reviewer-test-key"}
AGENT = {"X-API-Key": "agent-test-key"}


@pytest.fixture
def client():
    s = Settings(db_path=":memory:", admin_api_key="admin-test-key", reviewer_keys={"alice": "reviewer-test-key"},
                 demo_agent_key="agent-test-key", rate_limit_per_minute=1000)
    app = create_app(s, Store(":memory:"))
    c = TestClient(app)
    c.agent_id = app.state.demo_agent_id
    c.tools = app.state.tools
    return c


def body(c, tool, **kw):
    b = {"agent_id": c.agent_id, "tool_name": tool, "arguments": {}, "destination": "internal", "data_labels": []}
    b.update(kw)
    return b


def test_health_and_version(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/version").json()["version"]


def test_unauthenticated_requests_rejected(client):
    assert client.post("/v1/actions", json=body(client, "create_case")).status_code == 401
    assert client.get("/v1/actions").status_code == 401


def test_agent_cannot_impersonate_another_agent(client):
    r = client.post("/v1/actions", json=body(client, "create_case", agent_id="agt_other"), headers=AGENT)
    assert r.status_code == 403


def test_agent_cannot_read_or_approve(client):
    assert client.get("/v1/actions", headers=AGENT).status_code == 403
    assert client.post("/v1/approvals/apr_x/approve", json={}, headers=AGENT).status_code == 403


def test_full_flow_allow_deny_approval(client):
    ok = client.post("/v1/actions", json=body(client, "create_case", arguments={"subject": "hi"}), headers=AGENT).json()
    assert ok["decision"] == "ALLOW" and ok["status"] == "EXECUTED"

    deny = client.post("/v1/actions", json=body(client, "delete_customer", resource="CUST-001"), headers=AGENT).json()
    assert deny["decision"] == "DENY"

    pend = client.post("/v1/actions", headers=AGENT, json=body(
        client, "send_email", arguments={"to": "ailsa@example.com", "subject": "Statement"},
        destination="external", data_labels=["CONFIDENTIAL"])).json()
    assert pend["decision"] == "REQUIRE_APPROVAL"
    assert client.tools.outbox == []

    queue = client.get("/v1/approvals", headers=REVIEWER).json()
    assert [a["id"] for a in queue] == [pend["approval_id"]]

    done = client.post(f"/v1/approvals/{pend['approval_id']}/approve", json={"reason": "verified"}, headers=REVIEWER).json()
    assert done["status"] == "EXECUTED" and len(client.tools.outbox) == 1

    detail = client.get(f"/v1/actions/{pend['request_id']}", headers=REVIEWER).json()
    assert detail["approvals"][0]["reviewer"] == "alice"
    assert [e["event_type"] for e in detail["audit"]][-1] == "tool.executed"

    stats = client.get("/v1/stats", headers=REVIEWER).json()
    assert stats["total"] == 3 and stats["denied"] == 1


def test_reviewer_cannot_edit_policies(client):
    r = client.post("/v1/policies", headers=REVIEWER, json={"name": "x", "rule": {"effect": "DENY", "match": {}}})
    assert r.status_code == 403


def test_invalid_policy_rejected(client):
    r = client.post("/v1/policies", headers=ADMIN, json={"name": "bad", "rule": {"effect": "MAYBE"}})
    assert r.status_code == 422


def test_policy_update_keeps_history(client):
    pols = client.get("/v1/policies", headers=ADMIN).json()["policies"]
    pid = pols[0]["id"]
    client.patch(f"/v1/policies/{pid}", headers=ADMIN, json={"enabled": False})
    hist = client.get(f"/v1/policies/{pid}/history", headers=ADMIN).json()
    assert [h["version"] for h in hist] == [1, 2]


def test_body_size_limit(client):
    big = body(client, "create_case", arguments={"subject": "x" * 70_000})
    assert client.post("/v1/actions", json=big, headers=AGENT).status_code == 413
