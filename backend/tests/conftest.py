import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.config import Settings  # noqa: E402
from app.db.store import Store  # noqa: E402
from app.services.gateway import Gateway  # noqa: E402
from app.services.seed import seed_demo  # noqa: E402
from app.tools.registry import FakeToolBackend  # noqa: E402


class Clock:
    def __init__(self, t: float = 1_700_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def settings():
    return Settings(db_path=":memory:", admin_api_key="admin-test-key",
                    reviewer_keys={"alice": "reviewer-test-key"}, approval_ttl_seconds=600)


@pytest.fixture
def env(settings, clock):
    store = Store(":memory:", clock=clock)
    seeded = seed_demo(store, agent_key="agent-test-key")
    tools = FakeToolBackend()
    gw = Gateway(store, settings, tools.adapters())

    class Env:
        pass

    e = Env()
    e.store, e.gw, e.tools, e.clock, e.settings = store, gw, tools, clock, settings
    e.agent_id = seeded["agent"]["id"]
    return e


def req(env, tool, **kw):
    base = {"agent_id": env.agent_id, "tool_name": tool, "resource": "", "arguments": {},
            "destination": "internal", "data_labels": []}
    base.update(kw)
    return base
