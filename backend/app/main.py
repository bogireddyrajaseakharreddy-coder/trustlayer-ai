"""FastAPI application: the HTTP face of the TrustLayer gateway.

Run:  uvicorn app.main:app --reload   (from the backend/ folder)
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from app.api.schemas import (ActionRequestIn, AgentIn, AgentPatch, ApprovalDecisionIn, PolicyIn,
                             PolicyPatch, ToolIn, ToolPatch)
from app.config import APP_NAME, APP_VERSION, Settings
from app.db.store import Store
from app.policy_engine.engine import PolicyValidationError, validate_rule
from app.security.auth import (ROLE_ADMIN, ROLE_AGENT, ROLE_REVIEWER, Principal, authenticate,
                               generate_key, has_role, hash_key)
from app.services.gateway import Gateway, GatewayError
from app.services.seed import seed_demo
from app.tools.registry import FakeToolBackend

logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')
log = logging.getLogger("trustlayer.api")
STATIC = Path(__file__).resolve().parent / "static"


def _ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        raise HTTPException(422, "dates must be ISO format, e.g. 2026-12-19 or 2026-12-19T10:00")


def create_app(settings: Settings | None = None, store: Store | None = None,
               adapters: dict[str, Callable] | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or Store(settings.db_path)
    seeded = seed_demo(store, agent_key=settings.demo_agent_key or None)
    if seeded["agent_key"] and not settings.demo_agent_key:
        log.warning("Demo agent created. agent_id=%s key=%s (shown once - store it safely)",
                    seeded["agent"]["id"], seeded["agent_key"])
    backend = FakeToolBackend()
    gateway = Gateway(store, settings, adapters or backend.adapters())

    app = FastAPI(title=APP_NAME, version=APP_VERSION,
                  description="Auditable policy gateway for AI-agent tool calls")
    app.state.store, app.state.gateway, app.state.tools = store, gateway, backend
    app.state.demo_agent_id = seeded["agent"]["id"]
    buckets: dict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------- middleware
    @app.middleware("http")
    async def limits(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_body_bytes:
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        ident = request.headers.get("x-api-key") or (request.client.host if request.client else "anon")
        ident = hash_key(ident)[:16]  # never keep raw keys in memory structures
        now = time.monotonic()
        q = buckets[ident]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= settings.rate_limit_per_minute:
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429)
        q.append(now)
        try:
            return await call_next(request)
        except Exception:
            log.exception("unhandled error")
            return JSONResponse({"detail": "internal error"}, status_code=500)

    # ------------------------------------------------------------ auth
    def principal(x_api_key: str | None = Header(default=None)) -> Principal:
        p = authenticate(x_api_key, store, settings)
        if p is None:
            store.add_audit("auth.failed", "anonymous", None, {"reason": "missing or invalid API key"})
            raise HTTPException(401, "missing or invalid X-API-Key")
        return p

    def require(*roles: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if not has_role(p, *roles):
                store.add_audit("auth.forbidden", f"{p.role}:{p.name}", None, {"required": roles})
                raise HTTPException(403, "insufficient role")
            return p
        return dep

    staff = require(ROLE_REVIEWER)
    admin = require(ROLE_ADMIN)

    def not_found(obj, what: str):
        if obj is None:
            raise HTTPException(404, f"{what} not found")
        return obj

    # --------------------------------------------------------- public
    @app.get("/health")
    def health():
        try:
            store.policy_set_version()
            return {"status": "ok"}
        except Exception:
            return JSONResponse({"status": "degraded"}, status_code=503)

    @app.get("/version")
    def version():
        return {"name": APP_NAME, "version": APP_VERSION}

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC / "dashboard.html")

    # --------------------------------------------------------- agents -> gateway
    @app.post("/v1/actions")
    def submit_action(body: ActionRequestIn, p: Principal = Depends(require(ROLE_AGENT))):
        if p.role == ROLE_AGENT and body.agent_id != p.agent_id:
            store.add_audit("auth.agent_mismatch", f"agent:{p.agent_id}", None, {"claimed_agent_id": body.agent_id})
            raise HTTPException(403, "agent_id does not match the API key")
        return gateway.submit(body.model_dump(), actor=f"{p.role}:{p.name}")

    @app.get("/v1/agent/actions/{request_id}")
    def agent_get_action(request_id: str, p: Principal = Depends(require(ROLE_AGENT))):
        try:
            return gateway.agent_view(request_id, p.agent_id or "")
        except GatewayError as e:
            raise HTTPException(e.status, e.message)

    @app.post("/v1/agent/actions/{request_id}/consume")
    def agent_consume(request_id: str, p: Principal = Depends(require(ROLE_AGENT))):
        try:
            return gateway.consume(request_id, p.agent_id or "")
        except GatewayError as e:
            raise HTTPException(e.status, e.message)

    # --------------------------------------------------------- read (staff)
    @app.get("/v1/actions")
    def list_actions(agent_id: str | None = None, tool_name: str | None = None, decision: str | None = None,
                     status: str | None = None, date_from: str | None = None, date_to: str | None = None,
                     limit: int = 200, _: Principal = Depends(staff)):
        gateway.expire_overdue()
        return store.list_action_requests(agent_id=agent_id, tool_name=tool_name, decision=decision, status=status,
                                          since=_ts(date_from), until=_ts(date_to), limit=min(limit, 1000))

    @app.get("/v1/actions/{request_id}")
    def get_action(request_id: str, _: Principal = Depends(staff)):
        row = not_found(store.get_action_request(request_id), "action request")
        return {**row, "approvals": store.approvals_for_request(request_id),
                "audit": store.list_audit(request_id)}

    @app.get("/v1/stats")
    def stats(_: Principal = Depends(staff)):
        gateway.expire_overdue()
        return store.stats()

    @app.get("/v1/audit")
    def audit(limit: int = 200, _: Principal = Depends(staff)):
        return store.list_audit(limit=min(limit, 2000))

    @app.get("/v1/whoami")
    def whoami(p: Principal = Depends(principal)):
        return {"name": p.name, "role": p.role, "agent_id": p.agent_id}

    # --------------------------------------------------------- approvals
    @app.get("/v1/approvals")
    def approvals(status: str | None = "PENDING", _: Principal = Depends(staff)):
        gateway.expire_overdue()
        out = []
        for a in store.list_approvals(status or None):
            out.append({**a, "action": store.get_action_request(a["action_request_id"])})
        return out

    def _decide(fn, approval_id: str, p: Principal, reason: str):
        try:
            return fn(approval_id, p.name, reason)
        except GatewayError as e:
            raise HTTPException(e.status, e.message)

    @app.post("/v1/approvals/{approval_id}/approve")
    def approve(approval_id: str, body: ApprovalDecisionIn, p: Principal = Depends(staff)):
        return _decide(gateway.approve, approval_id, p, body.reason)

    @app.post("/v1/approvals/{approval_id}/reject")
    def reject(approval_id: str, body: ApprovalDecisionIn, p: Principal = Depends(staff)):
        return _decide(gateway.reject, approval_id, p, body.reason)

    # --------------------------------------------------------- admin: registry
    @app.get("/v1/agents")
    def list_agents(_: Principal = Depends(staff)):
        return store.list_agents()

    @app.post("/v1/agents", status_code=201)
    def create_agent(body: AgentIn, p: Principal = Depends(admin)):
        key = generate_key()
        try:
            agent = store.create_agent(body.name, body.role, body.description, hash_key(key))
        except Exception:
            raise HTTPException(409, "agent name already exists")
        store.add_audit("agent.created", f"admin:{p.name}", None, {"agent_id": agent["id"], "role": body.role})
        return {**agent, "api_key": key, "note": "Store this key now; it is not shown again."}

    @app.patch("/v1/agents/{agent_id}")
    def patch_agent(agent_id: str, body: AgentPatch, p: Principal = Depends(admin)):
        not_found(store.get_agent(agent_id), "agent")
        store.add_audit("agent.status_changed", f"admin:{p.name}", None, {"agent_id": agent_id, "status": body.status})
        return store.set_agent_status(agent_id, body.status)

    @app.get("/v1/tools")
    def list_tools(_: Principal = Depends(staff)):
        return store.list_tools()

    @app.post("/v1/tools", status_code=201)
    def create_tool(body: ToolIn, p: Principal = Depends(admin)):
        if store.get_tool_by_name(body.name):
            raise HTTPException(409, "tool already registered")
        tool = store.create_tool(body.name, body.description, body.sensitivity, body.destructive, body.enabled)
        store.add_audit("tool.registered", f"admin:{p.name}", None, {"tool": body.name})
        return tool

    @app.patch("/v1/tools/{tool_id}")
    def patch_tool(tool_id: str, body: ToolPatch, p: Principal = Depends(admin)):
        not_found(store.get_tool(tool_id), "tool")
        store.add_audit("tool.enabled_changed", f"admin:{p.name}", None, {"tool_id": tool_id, "enabled": body.enabled})
        return store.set_tool_enabled(tool_id, body.enabled)

    # --------------------------------------------------------- admin: policies
    @app.get("/v1/policies")
    def list_policies(_: Principal = Depends(staff)):
        return {"policy_set_version": store.policy_set_version(), "policies": store.list_policies()}

    @app.post("/v1/policies", status_code=201)
    def create_policy(body: PolicyIn, p: Principal = Depends(admin)):
        try:
            validate_rule(body.rule)
        except PolicyValidationError as e:
            raise HTTPException(422, str(e))
        if any(x["name"] == body.name for x in store.list_policies()):
            raise HTTPException(409, "policy name already exists")
        pol = store.create_policy(body.name, body.rule, body.priority, body.enabled, changed_by=p.name)
        store.add_audit("policy.created", f"admin:{p.name}", None, {"policy": body.name, "rule": body.rule})
        return pol

    @app.patch("/v1/policies/{policy_id}")
    def patch_policy(policy_id: str, body: PolicyPatch, p: Principal = Depends(admin)):
        not_found(store.get_policy(policy_id), "policy")
        if body.rule is not None:
            try:
                validate_rule(body.rule)
            except PolicyValidationError as e:
                raise HTTPException(422, str(e))
        pol = store.update_policy(policy_id, rule=body.rule, priority=body.priority, enabled=body.enabled,
                                  changed_by=p.name)
        store.add_audit("policy.updated", f"admin:{p.name}", None,
                        {"policy": pol["name"], "version": pol["version"], "changes": body.model_dump(exclude_none=True)})
        return pol

    @app.get("/v1/policies/{policy_id}/history")
    def policy_history(policy_id: str, _: Principal = Depends(staff)):
        not_found(store.get_policy(policy_id), "policy")
        return store.policy_history(policy_id)

    return app
# Start with the factory so importing this module has no side effects:
#   uvicorn app.main:create_app --factory --reload
