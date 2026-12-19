"""API-key authentication and role-based authorisation.

Roles: agent (submit actions), reviewer (approve/reject + read), admin (everything).
Agent keys are stored only as SHA-256 hashes. Admin/reviewer keys come from env.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from app.config import Settings
from app.db.store import Store

ROLE_AGENT, ROLE_REVIEWER, ROLE_ADMIN = "agent", "reviewer", "admin"


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    agent_id: str | None = None


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def generate_key(prefix: str = "tl_agent") -> str:
    return f"{prefix}_{secrets.token_urlsafe(24)}"


def authenticate(key: str | None, store: Store, settings: Settings) -> Principal | None:
    if not key:
        return None
    if settings.admin_api_key and hmac.compare_digest(key, settings.admin_api_key):
        return Principal("admin", ROLE_ADMIN)
    for name, rk in settings.reviewer_keys.items():
        if rk and hmac.compare_digest(key, rk):
            return Principal(name, ROLE_REVIEWER)
    agent = store.find_agent_by_key_hash(hash_key(key))
    if agent:
        return Principal(agent["name"], ROLE_AGENT, agent_id=agent["id"])
    return None


def has_role(p: Principal, *roles: str) -> bool:
    return p.role == ROLE_ADMIN or p.role in roles
