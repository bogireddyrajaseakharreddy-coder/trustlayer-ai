from app.security import pii


def types(obj):
    return sorted(f["type"] for f in pii.scan(obj))


def test_detects_email_phone_and_keys():
    assert types({"a": "mail ravi@example.org"}) == ["email"]
    assert types({"a": "ring 07700 900123"}) == ["phone"]
    assert types({"a": "+44 7700 900456"}) == ["phone"]
    assert types({"a": "AKIA" + "ABCDEFGHIJKLMNOP"}) == ["secret"]
    assert types({"a": "token=abcdefgh12345"}) == ["secret"]
    assert types({"password": "hunter2!"}) == ["secret"]


def test_no_false_positive_on_case_number():
    assert types({"a": "CASE-0001 created for CUST-002"}) == []


def test_mask_is_deep_and_does_not_mutate():
    original = {"to": ["ravi@example.org"], "nested": {"api_key": "abc", "note": "07700 900123"}}
    masked = pii.mask(original)
    assert masked == {"to": ["r***@example.org"], "nested": {"api_key": "[REDACTED_SECRET]", "note": "***123"}}
    assert original["nested"]["api_key"] == "abc"
