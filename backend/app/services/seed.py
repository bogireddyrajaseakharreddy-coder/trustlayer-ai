"""Seed synthetic demo data: one support agent, the demo tools and default policies."""
from __future__ import annotations

import json
from pathlib import Path

from app.db.store import Store
from app.policy_engine.engine import validate_rule
from app.security.auth import generate_key, hash_key
from app.tools.registry import DEMO_TOOLS

DEFAULT_POLICIES = Path(__file__).resolve().parent.parent / "policy_engine" / "default_policies.json"


def seed_demo(store: Store, agent_key: str | None = None) -> dict:
    """Idempotent. Returns {'agent': {...}, 'agent_key': str | None} (key only when newly created)."""
    for t in DEMO_TOOLS:
        if store.get_tool_by_name(t["name"]) is None:
            store.create_tool(t["name"], t.get("description", ""), t.get("sensitivity", "MEDIUM"),
                              t.get("destructive", False), t.get("enabled", True))
    existing = {p["name"] for p in store.list_policies()}
    for p in json.loads(DEFAULT_POLICIES.read_text()):
        if p["name"] not in existing:
            store.create_policy(p["name"], validate_rule(p["rule"]), p["priority"], changed_by="seed")
    agent = next((a for a in store.list_agents() if a["name"] == "support-agent"), None)
    new_key = None
    if agent is None:
        new_key = agent_key or generate_key()
        agent = store.create_agent("support-agent", "support", "Demo AI support agent", hash_key(new_key))
    return {"agent": agent, "agent_key": new_key}
