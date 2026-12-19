"""Application settings, read from environment variables (see .env.example).

Secrets (API keys) are only ever read from the environment - never hardcode them.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

APP_NAME = "TrustLayer AI"
APP_VERSION = "0.1.0"


def _load_dotenv(path: str = ".env") -> None:
    """Minimal .env loader (no extra dependency). Existing env vars win."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _reviewers(value: str) -> dict[str, str]:
    """Parse 'alice:key1,bob:key2' into {'alice': 'key1', ...}."""
    out: dict[str, str] = {}
    for item in _csv(value):
        if ":" in item:
            name, key = item.split(":", 1)
            out[name.strip()] = key.strip()
    return out


@dataclass
class Settings:
    db_path: str = "trustlayer.db"
    admin_api_key: str = ""
    reviewer_keys: dict[str, str] = field(default_factory=dict)
    demo_agent_key: str = ""
    approval_ttl_seconds: int = 900
    internal_email_domains: list[str] = field(default_factory=lambda: ["trustlayer-demo.test"])
    allowed_destination_hosts: list[str] = field(default_factory=lambda: ["api.trustlayer-demo.test"])
    rate_limit_per_minute: int = 120
    max_body_bytes: int = 64 * 1024
    risk_medium_threshold: int = 30
    risk_high_threshold: int = 60

    @classmethod
    def from_env(cls) -> "Settings":
        _load_dotenv()
        e = os.environ.get
        return cls(
            db_path=e("TRUSTLAYER_DB_PATH", "trustlayer.db"),
            admin_api_key=e("TRUSTLAYER_ADMIN_KEY", ""),
            reviewer_keys=_reviewers(e("TRUSTLAYER_REVIEWER_KEYS", "")),
            demo_agent_key=e("TRUSTLAYER_DEMO_AGENT_KEY", ""),
            approval_ttl_seconds=int(e("TRUSTLAYER_APPROVAL_TTL_SECONDS", "900")),
            internal_email_domains=_csv(e("TRUSTLAYER_INTERNAL_EMAIL_DOMAINS", "trustlayer-demo.test")),
            allowed_destination_hosts=_csv(e("TRUSTLAYER_ALLOWED_DESTINATION_HOSTS", "api.trustlayer-demo.test")),
            rate_limit_per_minute=int(e("TRUSTLAYER_RATE_LIMIT_PER_MINUTE", "120")),
            max_body_bytes=int(e("TRUSTLAYER_MAX_BODY_BYTES", str(64 * 1024))),
        )
