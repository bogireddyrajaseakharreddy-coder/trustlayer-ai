"""Fake tool adapters operating on SYNTHETIC data only.

Design rule: these functions are private to the gateway. The demo agent never
imports this module; it can only ask the gateway to run a tool.
"""
from __future__ import annotations

import time
from typing import Any, Callable

SYNTHETIC_CUSTOMERS = {
    "CUST-001": {"id": "CUST-001", "name": "Ailsa Fictional", "email": "ailsa@example.com", "tier": "Gold"},
    "CUST-002": {"id": "CUST-002", "name": "Ravi Sample", "email": "ravi@example.org", "tier": "Silver"},
    "CUST-003": {"id": "CUST-003", "name": "Morag Testcase", "email": "morag@example.net", "tier": "Bronze"},
}


class FakeToolBackend:
    """Holds the side effects of fake tools so tests can prove what did / did not run."""

    def __init__(self) -> None:
        self.cases: list[dict] = []
        self.outbox: list[dict] = []
        self.deleted: list[str] = []
        self.calls: list[tuple[str, dict]] = []

    def read_customer(self, resource: str, args: dict) -> dict:
        cid = args.get("customer_id") or resource
        cust = SYNTHETIC_CUSTOMERS.get(cid)
        if not cust:
            raise ValueError(f"customer {cid} not found")
        return {"customer": cust}

    def create_case(self, resource: str, args: dict) -> dict:
        case = {"case_id": f"CASE-{len(self.cases) + 1:04d}", "subject": args.get("subject", ""),
                "customer_id": args.get("customer_id"), "created_at": time.time()}
        self.cases.append(case)
        return case

    def send_email(self, resource: str, args: dict) -> dict:
        # Never actually sends anything - it writes to an in-memory outbox.
        msg = {"to": args.get("to"), "subject": args.get("subject", ""), "body": args.get("body", "")}
        self.outbox.append(msg)
        return {"queued": True, "outbox_size": len(self.outbox)}

    def delete_customer(self, resource: str, args: dict) -> dict:
        self.deleted.append(args.get("customer_id") or resource)
        return {"deleted": True}

    def adapters(self) -> dict[str, Callable[[str, dict], dict]]:
        def wrap(name: str, fn: Callable[[str, dict], dict]):
            def run(resource: str, args: dict) -> dict:
                self.calls.append((name, args))
                return fn(resource, args)
            return run
        return {n: wrap(n, getattr(self, n)) for n in ("read_customer", "create_case", "send_email", "delete_customer")}


DEMO_TOOLS: list[dict[str, Any]] = [
    {"name": "read_customer", "description": "Read a synthetic customer record", "sensitivity": "MEDIUM"},
    {"name": "create_case", "description": "Create a support case", "sensitivity": "LOW"},
    {"name": "send_email", "description": "Send an email (fake outbox)", "sensitivity": "MEDIUM"},
    {"name": "delete_customer", "description": "Delete a customer (disabled in demo)", "sensitivity": "HIGH",
     "destructive": True, "enabled": False},
    # Executed by Salesforce itself after TrustLayer authorises (no local adapter):
    {"name": "sf_create_case", "description": "Create a Case in a Salesforce Developer org", "sensitivity": "LOW"},
    {"name": "sf_issue_refund", "description": "Issue a refund recorded in Salesforce", "sensitivity": "HIGH",
     "destructive": True},
]
