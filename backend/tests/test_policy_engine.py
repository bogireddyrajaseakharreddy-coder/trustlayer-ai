import pytest

from app.config import Settings
from app.models.schemas import ALLOW, DENY, REQUIRE_APPROVAL, ActionRequest
from app.policy_engine.engine import PolicyValidationError, evaluate, validate_rule

S = Settings()
AGENT = {"id": "agt_1", "role": "support", "status": "active"}
TOOL = {"id": "tool_1", "name": "send_email", "sensitivity": "MEDIUM", "enabled": True, "destructive": False}


def pol(name, effect, match, priority=100, version=1):
    return {"name": name, "priority": priority, "enabled": True, "version": version,
            "rule": {"match": match, "effect": effect}}


def r(**kw):
    base = dict(agent_id="agt_1", tool_name="send_email", arguments={"to": "x@trustlayer-demo.test"})
    base.update(kw)
    return ActionRequest(**base)


def test_default_deny_when_no_policy_matches():
    d = evaluate(r(), AGENT, TOOL, [], 1, S)
    assert d.decision == DENY and d.matched_policy == "builtin:default_deny"


def test_allow_when_policy_matches():
    d = evaluate(r(), AGENT, TOOL, [pol("allow", ALLOW, {"tools": ["send_email"]})], 1, S)
    assert d.decision == ALLOW and d.matched_policy == "allow"


def test_most_restrictive_wins_regardless_of_priority():
    policies = [pol("allow", ALLOW, {"tools": ["send_email"]}, priority=999),
                pol("approve", REQUIRE_APPROVAL, {"tools": ["send_email"]}, priority=1)]
    d = evaluate(r(), AGENT, TOOL, policies, 1, S)
    assert d.decision == REQUIRE_APPROVAL and "also matched: allow" in d.reason


def test_priority_breaks_ties_between_same_effect():
    policies = [pol("low", DENY, {}, priority=1), pol("high", DENY, {}, priority=50)]
    assert evaluate(r(), AGENT, TOOL, policies, 1, S).matched_policy == "high"


def test_deterministic_same_input_same_output():
    policies = [pol("a", ALLOW, {"roles": ["support"]}), pol("b", REQUIRE_APPROVAL, {"min_risk": 40})]
    results = {evaluate(r(destination="external"), AGENT, TOOL, policies, 3, S).to_dict().__repr__() for _ in range(20)}
    assert len(results) == 1


def test_external_recipient_detected_from_arguments():
    d = evaluate(r(arguments={"to": "someone@gmail.example"}), AGENT, TOOL,
                 [pol("ext", REQUIRE_APPROVAL, {"destinations": ["external"]})], 1, S)
    assert d.decision == REQUIRE_APPROVAL
    assert any(x.factor == "external_recipient" for x in d.risk_reasons)


def test_risk_reasons_explain_score():
    d = evaluate(r(destination="external", data_labels=["RESTRICTED"]), AGENT, TOOL, [pol("a", ALLOW, {})], 1, S)
    assert d.risk_score == sum(x.points for x in d.risk_reasons) or d.risk_score == 100
    assert {x.factor for x in d.risk_reasons} >= {"tool_sensitivity", "external_recipient", "data_label"}
    assert d.risk_level == "HIGH"


def test_unusual_destination():
    d = evaluate(r(destination="https://evil.example/upload", arguments={}), AGENT, TOOL, [pol("a", ALLOW, {})], 1, S)
    assert any(x.factor == "unusual_destination" for x in d.risk_reasons)


def test_unknown_data_label_denied():
    d = evaluate(r(data_labels=["TOP_SECRET"]), AGENT, TOOL, [pol("a", ALLOW, {})], 1, S)
    assert d.decision == DENY


@pytest.mark.parametrize("rule", [
    "not a dict",
    {"effect": "MAYBE"},
    {"effect": "ALLOW", "match": {"toolz": ["x"]}},
    {"effect": "ALLOW", "match": {"min_risk": "high"}},
    {"effect": "ALLOW", "match": {"data_labels_any": ["SECRETISH"]}},
    {"effect": "ALLOW", "match": {"destinations": ["mars"]}},
    {"effect": "ALLOW", "match": {"contains_pii": "yes"}},
    {"effect": "ALLOW", "extra": 1},
])
def test_invalid_rules_rejected(rule):
    with pytest.raises(PolicyValidationError):
        validate_rule(rule)


def test_valid_rule_accepted():
    assert validate_rule({"effect": "DENY", "match": {"tools": ["a"], "min_risk": 10, "contains_secret": True}})
