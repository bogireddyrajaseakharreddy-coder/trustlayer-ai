"""The TrustLayer gateway: the ONLY path from an agent to a protected tool.

submit()  -> evaluate -> ALLOW: execute | REQUIRE_APPROVAL: park | DENY: refuse
approve() -> re-evaluate with the current policy set -> execute or refuse
Every step writes an audit event. Errors fail closed (DENY, nothing executes).
"""
from __future__ import annotations

import json
import logging
from typing import Any, Callable

from app.config import Settings
from app.db.store import Store
from app.models.schemas import (ALLOW, DENY, REQUIRE_APPROVAL, ST_AUTHORISED, ST_CONSUMED, ST_DENIED,
                                ST_EXECUTED, ST_EXPIRED, ST_FAILED, ST_PENDING, ST_REJECTED, ST_STALE,
                                ActionRequest, Decision)
from app.policy_engine import engine
from app.security import pii

log = logging.getLogger("trustlayer.gateway")


class GatewayError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class Gateway:
    def __init__(self, store: Store, settings: Settings, adapters: dict[str, Callable[[str, dict], dict]]):
        self.store = store
        self.settings = settings
        self._adapters = adapters  # private: never handed to agents

    # ------------------------------------------------------------ helpers
    def _evaluate(self, req: ActionRequest) -> tuple[Decision, dict | None, dict | None]:
        agent = self.store.get_agent(req.agent_id)
        tool = self.store.get_tool_by_name(req.tool_name)
        policies = self.store.list_policies()
        version = self.store.policy_set_version()
        return engine.evaluate(req, agent, tool, policies, version, self.settings), agent, tool

    def _audit(self, event_type: str, actor: str, request_id: str | None, details: dict) -> None:
        try:
            self.store.add_audit(event_type, actor, request_id, details)
        except Exception:  # audit failure must never be silent
            log.exception("audit write failed for %s", event_type)
            raise

    def _execute(self, request_id: str, req: ActionRequest, actor: str) -> dict:
        adapter = self._adapters.get(req.tool_name)
        if adapter is None:
            # Registered tool with no local adapter: the caller (e.g. Salesforce Apex) performs the
            # operation itself, but only after consuming this one-time authorisation.
            self.store.update_action_request(request_id, status=ST_AUTHORISED, pending_payload=None)
            self._audit("tool.authorised_for_caller", actor, request_id, {"tool": req.tool_name})
            return {"status": ST_AUTHORISED, "result": None}
        try:
            result = adapter(req.resource, req.arguments)
        except Exception as exc:
            safe = pii.mask_text(str(exc))[:200]
            self.store.update_action_request(request_id, status=ST_FAILED, pending_payload=None,
                                             result_json={"error": safe})
            self._audit("tool.failed", actor, request_id, {"error": safe})
            return {"status": ST_FAILED, "result": None}
        masked_result = pii.mask(result)
        self.store.update_action_request(request_id, status=ST_EXECUTED, pending_payload=None, result_json=masked_result)
        self._audit("tool.executed", actor, request_id, {"tool": req.tool_name, "result": masked_result})
        return {"status": ST_EXECUTED, "result": masked_result}

    @staticmethod
    def _summary(req: ActionRequest) -> str:
        text = f"{req.tool_name} on '{req.resource}' -> {req.destination}; args: {json.dumps(req.arguments, default=str)}"
        return pii.mask_text(text)[:500]

    @staticmethod
    def _public(row: dict, extra: dict | None = None) -> dict:
        out = {k: row.get(k) for k in ("id", "agent_id", "tool_name", "status", "decision", "risk_score",
                                       "risk_level", "risk_reasons", "matched_policy", "reason", "policy_version")}
        out["request_id"] = out.pop("id")
        if extra:
            out.update(extra)
        return out

    # ------------------------------------------------------------- submit
    def submit(self, payload: dict[str, Any], actor: str | None = None) -> dict:
        req = ActionRequest.from_dict(payload)
        actor = actor or f"agent:{req.agent_id or 'unknown'}"
        try:
            decision, agent, tool = self._evaluate(req)
        except Exception:
            log.exception("policy evaluation failed - failing closed")
            try:
                self._audit("gateway.error", actor, None, {"tool": req.tool_name, "error": "evaluation failed"})
            except Exception:
                pass
            return {"request_id": None, "decision": DENY, "status": ST_DENIED,
                    "reason": "TrustLayer could not evaluate this request safely (fail closed)",
                    "risk_score": None, "risk_level": None, "risk_reasons": [], "matched_policy": "builtin:fail_closed"}

        try:
            row =self.store.create_action_request(
                agent_id=req.agent_id, tool_id=tool["id"] if tool else None, tool_name=req.tool_name,
                resource=pii.mask_text(req.resource), destination=pii.mask_text(req.destination),
                data_labels=req.data_labels, input_summary=self._summary(req),
                arguments_masked=pii.mask(req.arguments),
                # Original arguments are kept ONLY while an approval is pending, then wiped.
                pending_payload=req.to_dict() if decision.decision == REQUIRE_APPROVAL else None,
                status=ST_PENDING if decision.decision == REQUIRE_APPROVAL else (ST_DENIED if decision.decision == DENY else "EVALUATED"),
                decision=decision.decision, risk_score=decision.risk_score, risk_level=decision.risk_level,
                risk_reasons=[r.__dict__ for r in decision.risk_reasons], matched_policy=decision.matched_policy,
                reason=decision.reason, policy_version=decision.policy_version)
            rid = row["id"]
            self._audit("action.requested", actor, rid, {"summary": row["input_summary"], "data_labels": req.data_labels})
            self._audit("policy.decision", "trustlayer", rid, {
                "decision": decision.decision, "reason": decision.reason, "matched_policy": decision.matched_policy,
                "policy_version": decision.policy_version, "risk_score": decision.risk_score,
                "pii_findings": decision.pii_findings})

            extra: dict[str, Any] = {"pii_findings": decision.pii_findings}
            if decision.decision == ALLOW:
                extra.update(self._execute(rid, req, actor))
            elif decision.decision == REQUIRE_APPROVAL:
                apr = self.store.create_approval(rid, decision.policy_version, self.settings.approval_ttl_seconds)
                self._audit("approval.created", "trustlayer", rid, {"approval_id": apr["id"], "expires_at": apr["expires_at"]})
                extra.update({"status": ST_PENDING, "approval_id": apr["id"], "expires_at": apr["expires_at"]})
            else:
                extra["status"] = ST_DENIED
            return self._public(self.store.get_action_request(rid), extra)
        except Exception:
            log.exception("gateway failure after evaluation - failing closed")
            return {"request_id": None, "decision": DENY, "status": ST_DENIED,
                    "reason": "TrustLayer storage error (fail closed)", "matched_policy": "builtin:fail_closed",
                    "risk_score": None, "risk_level": None, "risk_reasons": []}

    # ---------------------------------------------------------- approvals
    def expire_overdue(self) -> int:
        now = self.store.clock()
        n = 0
        for apr in self.store.list_approvals("PENDING"):
            if apr["expires_at"] <= now:
                if self.store.decide_approval(apr["id"], status="EXPIRED", reviewer=None, decision=None,
                                              reason="approval window elapsed"):
                    self.store.update_action_request(apr["action_request_id"], status=ST_EXPIRED, pending_payload=None)
                    self._audit("approval.expired", "trustlayer", apr["action_request_id"], {"approval_id": apr["id"]})
                    n += 1
        return n

    def _load_pending(self, approval_id: str) -> tuple[dict, dict]:
        self.expire_overdue()
        apr = self.store.get_approval(approval_id)
        if apr is None:
            raise GatewayError(404, "approval not found")
        if apr["status"] != "PENDING":
            raise GatewayError(409, f"approval is {apr['status']}")
        row = self.store.get_action_request(apr["action_request_id"], include_payload=True)
        return apr, row

    def reject(self, approval_id: str, reviewer: str, reason: str) -> dict:
        if not reason or not reason.strip():
            raise GatewayError(422, "a reason is required to reject")
        apr, row = self._load_pending(approval_id)
        if not self.store.decide_approval(approval_id, status="REJECTED", reviewer=reviewer, decision="REJECT", reason=reason):
            raise GatewayError(409, "approval already decided")
        self.store.update_action_request(row["id"], status=ST_REJECTED, pending_payload=None)
        self._audit("approval.rejected", f"reviewer:{reviewer}", row["id"], {"approval_id": approval_id, "reason": reason})
        return self._public(self.store.get_action_request(row["id"]), {"approval_id": approval_id})

    def approve(self, approval_id: str, reviewer: str, reason: str = "") -> dict:
        apr, row = self._load_pending(approval_id)
        if not self.store.decide_approval(approval_id, status="APPROVED", reviewer=reviewer, decision="APPROVE", reason=reason):
            raise GatewayError(409, "approval already decided")
        rid = row["id"]
        self._audit("approval.approved", f"reviewer:{reviewer}", rid, {"approval_id": approval_id, "reason": reason})
        req = ActionRequest.from_dict(row["pending_payload"] or {})

        # Re-check policy immediately before execution.
        try:
            decision, _, _ = self._evaluate(req)
        except Exception:
            log.exception("re-evaluation failed - failing closed")
            self.store.update_action_request(rid, status=ST_DENIED, pending_payload=None)
            self._audit("gateway.error", "trustlayer", rid, {"error": "re-evaluation failed"})
            return self._public(self.store.get_action_request(rid), {"approval_id": approval_id})

        self._audit("policy.recheck", "trustlayer", rid, {"decision": decision.decision, "reason": decision.reason,
                                                          "policy_version": decision.policy_version,
                                                          "approved_under_version": apr["policy_version"]})
        if decision.decision == DENY:
            self.store.update_action_request(rid, status=ST_DENIED, pending_payload=None,
                                             reason=f"Denied on re-check: {decision.reason}")
            return self._public(self.store.get_action_request(rid), {"approval_id": approval_id})
        if decision.decision == REQUIRE_APPROVAL and decision.policy_version != apr["policy_version"]:
            # Policies changed since the reviewer looked at it: the old approval is stale.
            self.store.update_action_request(rid, status=ST_STALE, pending_payload=None,
                                             reason="Policy set changed after approval was requested; resubmit for a fresh review")
            self._audit("approval.stale", "trustlayer", rid, {"approval_id": approval_id})
            return self._public(self.store.get_action_request(rid), {"approval_id": approval_id})

        result = self._execute(rid, req, f"reviewer:{reviewer}")
        return self._public(self.store.get_action_request(rid), {"approval_id": approval_id, **result})

    # ------------------------------------------------- caller-executed tools
    def agent_view(self, request_id: str, agent_id: str) -> dict:
        row = self.store.get_action_request(request_id)
        if row is None or row["agent_id"] != agent_id:
            raise GatewayError(404, "action request not found")
        self.expire_overdue()
        return self._public(self.store.get_action_request(request_id))

    def consume(self, request_id: str, agent_id: str) -> dict:
        """AUTHORISED -> CONSUMED exactly once. The caller executes only if this succeeds."""
        row = self.store.get_action_request(request_id)
        if row is None or row["agent_id"] != agent_id:
            raise GatewayError(404, "action request not found")
        if not self.store.transition_status(request_id, ST_AUTHORISED, ST_CONSUMED):
            raise GatewayError(409, f"action is {row['status']}, not AUTHORISED")
        self._audit("authorisation.consumed", f"agent:{agent_id}", request_id, {})
        fresh = self.store.get_action_request(request_id)
        # The caller must execute exactly what was evaluated/approved, not its own copy.
        return self._public(fresh, {"approved_arguments": fresh["arguments_masked"], "resource": fresh["resource"]})
