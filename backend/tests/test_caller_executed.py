"""Salesforce-style tools: TrustLayer decides, the caller executes once after consuming."""
import pytest

from app.security.auth import hash_key
from app.services.gateway import GatewayError


@pytest.fixture
def sf(env):
    agent = env.store.create_agent("salesforce-agent", "salesforce", "", hash_key("sf-key"))
    return agent["id"]


def sub(env, agent_id, tool, **kw):
    return env.gw.submit({"agent_id": agent_id, "tool_name": tool, "arguments": kw.pop("arguments", {}), **kw})


def test_low_risk_case_is_authorised_and_consumable_once(env, sf):
    r = sub(env, sf, "sf_create_case", arguments={"subject": "Test case"})
    assert r["decision"] == "ALLOW" and r["status"] == "AUTHORISED"
    assert env.gw.consume(r["request_id"], sf)["status"] == "CONSUMED"
    with pytest.raises(GatewayError) as e:
        env.gw.consume(r["request_id"], sf)
    assert e.value.status == 409


def test_refund_requires_approval_before_it_can_be_consumed(env, sf):
    r = sub(env, sf, "sf_issue_refund", arguments={"amount": 120, "order": "ORD-1"})
    assert r["decision"] == "REQUIRE_APPROVAL"
    with pytest.raises(GatewayError):
        env.gw.consume(r["request_id"], sf)
    env.gw.approve(r["approval_id"], "alice", "within refund policy")
    assert env.gw.agent_view(r["request_id"], sf)["status"] == "AUTHORISED"
    out = env.gw.consume(r["request_id"], sf)
    assert out["status"] == "CONSUMED" and out["approved_arguments"] == {"amount": 120, "order": "ORD-1"}


def test_other_agent_cannot_see_or_consume(env, sf):
    r = sub(env, sf, "sf_create_case")
    with pytest.raises(GatewayError) as e:
        env.gw.consume(r["request_id"], env.agent_id)
    assert e.value.status == 404


def test_support_agent_cannot_use_salesforce_tools(env, sf):
    r = sub(env, env.agent_id, "sf_create_case")
    assert r["decision"] == "DENY"
