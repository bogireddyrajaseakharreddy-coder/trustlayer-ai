"""One test per row of the blueprint's 'Testing and security checklist' (section 6)."""
import json

from conftest import req

from app.models.schemas import ALLOW, DENY, REQUIRE_APPROVAL


def audit_types(env, rid):
    return [a["event_type"] for a in env.store.list_audit(rid)]


def external_email(env, **kw):
    return req(env, "send_email", resource="CUST-001",
               arguments={"to": "ailsa@example.com", "subject": "Your statement", "body": "Attached."},
               destination="external", data_labels=["CONFIDENTIAL"], **kw)


def test_unknown_agent_denied_and_audited(env):
    r = env.gw.submit(req(env, "read_customer", agent_id="agt_does_not_exist"))
    assert r["decision"] == DENY and "Unknown agent" in r["reason"]
    assert "policy.decision" in audit_types(env, r["request_id"])
    assert env.tools.calls == []


def test_unknown_tool_denied_and_not_executed(env):
    r = env.gw.submit(req(env, "transfer_funds"))
    assert r["decision"] == DENY and r["matched_policy"] == "builtin:unknown_tool"
    assert env.tools.calls == []


def test_disabled_tool_denied(env):
    r = env.gw.submit(req(env, "delete_customer", resource="CUST-001"))
    assert r["decision"] == DENY and "disabled" in r["reason"]
    assert env.tools.deleted == []


def test_disabled_agent_denied(env):
    env.store.set_agent_status(env.agent_id, "disabled")
    r = env.gw.submit(req(env, "read_customer", resource="CUST-001"))
    assert r["decision"] == DENY and "disabled" in r["reason"].lower()


def test_low_risk_permitted_action_executes_and_is_audited(env):
    r = env.gw.submit(req(env, "create_case", arguments={"subject": "Broken login", "customer_id": "CUST-002"}))
    assert r["decision"] == ALLOW and r["status"] == "EXECUTED"
    assert len(env.tools.cases) == 1
    assert audit_types(env, r["request_id"]) == ["action.requested", "policy.decision", "tool.executed"]


def test_sensitive_action_requires_approval_and_does_not_execute(env):
    r = env.gw.submit(external_email(env))
    assert r["decision"] == REQUIRE_APPROVAL and r["status"] == "PENDING_APPROVAL"
    assert env.tools.outbox == []
    assert r["approval_id"]


def test_approved_action_executes_once(env):
    r = env.gw.submit(external_email(env))
    out = env.gw.approve(r["approval_id"], "alice", "customer requested it")
    assert out["status"] == "EXECUTED"
    assert len(env.tools.outbox) == 1
    # second approval attempt is refused
    try:
        env.gw.approve(r["approval_id"], "alice")
        raise AssertionError("expected conflict")
    except Exception as exc:
        assert getattr(exc, "status", None) == 409
    assert len(env.tools.outbox) == 1


def test_rejected_approval_does_not_execute_and_records_reviewer(env):
    r = env.gw.submit(external_email(env))
    out = env.gw.reject(r["approval_id"], "alice", "customer not verified")
    assert out["status"] == "REJECTED"
    assert env.tools.outbox == []
    apr = env.store.get_approval(r["approval_id"])
    assert apr["reviewer"] == "alice" and apr["reason"] == "customer not verified"


def test_reject_requires_reason(env):
    r = env.gw.submit(external_email(env))
    try:
        env.gw.reject(r["approval_id"], "alice", "  ")
        raise AssertionError("expected 422")
    except Exception as exc:
        assert getattr(exc, "status", None) == 422


def test_policy_changed_after_request_makes_approval_stale(env):
    r = env.gw.submit(external_email(env))
    pol = next(p for p in env.store.list_policies() if p["name"] == "approve-external-email")
    env.store.update_policy(pol["id"], priority=pol["priority"] + 1, changed_by="admin")
    out = env.gw.approve(r["approval_id"], "alice", "ok")
    assert out["status"] == "STALE_APPROVAL"
    assert env.tools.outbox == []


def test_policy_changed_to_deny_blocks_approved_action(env):
    r = env.gw.submit(external_email(env))
    env.store.create_policy("deny-all-email", {"match": {"tools": ["send_email"]}, "effect": "DENY"}, 2000)
    out = env.gw.approve(r["approval_id"], "alice", "ok")
    assert out["status"] == "DENIED"
    assert env.tools.outbox == []


def test_expired_approval_cannot_be_used(env):
    r = env.gw.submit(external_email(env))
    env.clock.advance(env.settings.approval_ttl_seconds + 1)
    try:
        env.gw.approve(r["approval_id"], "alice")
        raise AssertionError("expected conflict")
    except Exception as exc:
        assert getattr(exc, "status", None) == 409
    assert env.store.get_action_request(r["request_id"])["status"] == "EXPIRED"
    assert env.tools.outbox == []


def test_database_unavailable_fails_closed(env):
    env.store.conn.close()
    r = env.gw.submit(req(env, "create_case", arguments={"subject": "x"}))
    assert r["decision"] == DENY and "fail closed" in r["reason"]
    assert env.tools.cases == []


def test_pii_is_masked_in_storage_and_logs(env):
    r = env.gw.submit(req(env, "create_case", arguments={
        "subject": "Call me on 07700 900123 or ravi@example.org", "customer_id": "CUST-002"}))
    row = env.store.get_action_request(r["request_id"])
    blob = json.dumps(row) + json.dumps(env.store.list_audit(r["request_id"]))
    assert "07700 900123" not in blob and "ravi@example.org" not in blob
    assert "***123" in blob and "r***@example.org" in blob
    assert {f["type"] for f in r["pii_findings"]} == {"phone", "email"}


def test_secret_in_request_is_denied_and_never_stored(env):
    key = "sk_live_" + "A1b2C3d4E5f6G7h8I9j0"
    r = env.gw.submit(req(env, "send_email", arguments={"to": "ops@trustlayer-demo.test", "body": f"key {key}"}))
    assert r["decision"] == DENY and r["matched_policy"] == "deny-secrets"
    blob = json.dumps(env.store.get_action_request(r["request_id"], include_payload=True))
    blob += json.dumps(env.store.list_audit(r["request_id"]))
    assert key not in blob
    assert env.tools.outbox == []


def test_pending_payload_is_wiped_after_decision(env):
    r = env.gw.submit(external_email(env))
    assert env.store.get_action_request(r["request_id"], include_payload=True)["pending_payload"]
    env.gw.reject(r["approval_id"], "alice", "no")
    assert env.store.get_action_request(r["request_id"], include_payload=True)["pending_payload"] is None


def test_audit_log_is_append_only(env):
    env.gw.submit(req(env, "create_case", arguments={"subject": "x"}))
    import sqlite3
    import pytest
    with pytest.raises(sqlite3.DatabaseError):
        env.store.conn.execute("UPDATE audit_events SET actor='mallory'")
    with pytest.raises(sqlite3.DatabaseError):
        env.store.conn.execute("DELETE FROM audit_events")
