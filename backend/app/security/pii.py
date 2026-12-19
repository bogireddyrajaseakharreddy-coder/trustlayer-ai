"""Sensitive-data detection and masking.

Deliberately simple, explainable regex rules for *test* patterns. This is not a
complete DLP product: it will miss things and can produce false positives.
"""
from __future__ import annotations

import copy
import re
from typing import Any

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RES = [
    re.compile(r"(?<![\w+])(?:\+44\s?7\d{3}|07\d{3})\s?\d{3}\s?\d{3}(?!\w)"),          # UK mobile
    re.compile(r"(?<![\w+])\+\d{1,3}[\s-]\d{2,4}[\s-]\d{3,4}[\s-]?\d{3,4}(?!\w)"),       # international
]
SECRET_RES = [
    ("stripe_style_key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("assigned_secret", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*[^\s,;]{8,}")),
]
SECRET_FIELD_NAMES = {"password", "api_key", "apikey", "secret", "token", "access_token", "client_secret"}


def _mask_email(v: str) -> str:
    local, _, domain = v.partition("@")
    return f"{local[:1]}***@{domain}"


def _mask_phone(v: str) -> str:
    digits = re.sub(r"\D", "", v)
    return f"***{digits[-3:]}"


def _walk(obj: Any, path: str = "$"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


def scan(obj: Any) -> list[dict[str, str]]:
    """Return findings: [{'type': 'email'|'phone'|'secret', 'kind', 'path', 'masked'}]."""
    findings: list[dict[str, str]] = []
    for path, text in _walk(obj):
        field_name = path.rsplit(".", 1)[-1].lower()
        if field_name in SECRET_FIELD_NAMES and text:
            findings.append({"type": "secret", "kind": "secret_field", "path": path, "masked": "[REDACTED_SECRET]"})
            continue
        for kind, rx in SECRET_RES:
            for _ in rx.finditer(text):
                findings.append({"type": "secret", "kind": kind, "path": path, "masked": "[REDACTED_SECRET]"})
        for m in EMAIL_RE.finditer(text):
            findings.append({"type": "email", "kind": "email", "path": path, "masked": _mask_email(m.group())})
        seen_spans: list[tuple[int, int]] = []
        for rx in PHONE_RES:
            for m in rx.finditer(text):
                if any(m.start() < e and s < m.end() for s, e in seen_spans):
                    continue  # overlapping match from another phone pattern
                seen_spans.append(m.span())
                findings.append({"type": "phone", "kind": "phone", "path": path, "masked": _mask_phone(m.group())})
    return findings


def mask_text(text: str) -> str:
    for _, rx in SECRET_RES:
        text = rx.sub("[REDACTED_SECRET]", text)
    text = EMAIL_RE.sub(lambda m: _mask_email(m.group()), text)
    for rx in PHONE_RES:
        text = rx.sub(lambda m: _mask_phone(m.group()), text)
    return text


def mask(obj: Any) -> Any:
    """Deep copy of obj with sensitive values masked. Safe to log / store."""
    def _m(o: Any, key: str | None = None) -> Any:
        if isinstance(o, dict):
            return {k: _m(v, str(k)) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [_m(v) for v in o]
        if isinstance(o, str):
            if key and key.lower() in SECRET_FIELD_NAMES and o:
                return "[REDACTED_SECRET]"
            return mask_text(o)
        return copy.deepcopy(o)
    return _m(obj)
