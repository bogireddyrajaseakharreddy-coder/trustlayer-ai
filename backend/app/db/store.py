"""Persistence layer (SQLite via the standard library).

* Versioned migrations are tracked in `schema_migrations`.
* The audit table is append-only: SQLite triggers reject UPDATE and DELETE.
  (This is "tamper-evident-ish" for the demo, NOT tamper-proof: anyone with
  file access can still edit the database.)
* Swap to PostgreSQL later by re-implementing this class with the same methods.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from typing import Any

MIGRATIONS: list[tuple[int, str]] = [
    (1, """
    CREATE TABLE agents (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT DEFAULT '',
        role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
        api_key_hash TEXT, created_at REAL NOT NULL);
    CREATE TABLE tools (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT DEFAULT '',
        sensitivity TEXT NOT NULL DEFAULT 'MEDIUM', destructive INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL);
    CREATE TABLE policies (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, rule_json TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
        version INTEGER NOT NULL DEFAULT 1, updated_at REAL NOT NULL);
    CREATE TABLE policy_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, policy_id TEXT NOT NULL, version INTEGER NOT NULL,
        rule_json TEXT NOT NULL, priority INTEGER NOT NULL, enabled INTEGER NOT NULL,
        changed_by TEXT NOT NULL, changed_at REAL NOT NULL);
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    INSERT INTO meta(key, value) VALUES ('policy_set_version', '0');
    CREATE TABLE action_requests (
        id TEXT PRIMARY KEY, agent_id TEXT, tool_id TEXT, tool_name TEXT NOT NULL,
        resource TEXT, destination TEXT, data_labels TEXT, input_summary TEXT,
        arguments_masked TEXT, pending_payload TEXT, status TEXT NOT NULL,
        decision TEXT NOT NULL, risk_score INTEGER NOT NULL DEFAULT 0, risk_level TEXT,
        risk_reasons TEXT, matched_policy TEXT, reason TEXT, policy_version INTEGER,
        result_json TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL);
    CREATE INDEX ix_ar_created ON action_requests(created_at);
    CREATE TABLE approvals (
        id TEXT PRIMARY KEY, action_request_id TEXT NOT NULL REFERENCES action_requests(id),
        status TEXT NOT NULL DEFAULT 'PENDING', reviewer TEXT, decision TEXT, reason TEXT,
        policy_version INTEGER NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
        decided_at REAL);
    CREATE TABLE audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, actor TEXT NOT NULL,
        request_id TEXT, details TEXT NOT NULL, timestamp REAL NOT NULL);
    CREATE INDEX ix_audit_req ON audit_events(request_id);
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
        BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
        BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
    """),
]

JSON_COLS = {"data_labels", "arguments_masked", "risk_reasons", "result_json", "details", "pending_payload"}


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


class Store:
    def __init__(self, path: str = ":memory:", clock=time.time):
        self.clock = clock
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.migrate()

    # ---------------------------------------------------------------- infra
    def migrate(self) -> None:
        with self._lock:
            self.conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL)")
            done = {r[0] for r in self.conn.execute("SELECT version FROM schema_migrations")}
            for version, sql in MIGRATIONS:
                if version not in done:
                    self.conn.executescript(sql)
                    self.conn.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, self.clock()))
            self.conn.commit()

    def _row(self, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        d = dict(row)
        for k in list(d):
            if k in JSON_COLS and d[k] is not None:
                d[k] = json.loads(d[k])
        if "rule_json" in d:
            d["rule"] = json.loads(d.pop("rule_json"))
        for k in ("enabled", "destructive"):
            if k in d:
                d[k] = bool(d[k])
        d.pop("api_key_hash", None)
        return d

    def _q(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [self._row(r) for r in self.conn.execute(sql, args).fetchall()]

    def _one(self, sql: str, args: tuple = ()) -> dict | None:
        with self._lock:
            return self._row(self.conn.execute(sql, args).fetchone())

    def _exec(self, sql: str, args: tuple = ()) -> None:
        with self._lock:
            self.conn.execute(sql, args)
            self.conn.commit()

    # --------------------------------------------------------------- agents
    def create_agent(self, name: str, role: str, description: str = "", api_key_hash: str | None = None) -> dict:
        aid = new_id("agt")
        self._exec("INSERT INTO agents(id,name,description,role,status,api_key_hash,created_at) VALUES (?,?,?,?,?,?,?)",
                   (aid, name, description, role, "active", api_key_hash, self.clock()))
        return self.get_agent(aid)

    def get_agent(self, agent_id: str) -> dict | None:
        return self._one("SELECT * FROM agents WHERE id=?", (agent_id,))

    def find_agent_by_key_hash(self, key_hash: str) -> dict | None:
        return self._one("SELECT * FROM agents WHERE api_key_hash=?", (key_hash,))

    def list_agents(self) -> list[dict]:
        return self._q("SELECT * FROM agents ORDER BY created_at")

    def set_agent_status(self, agent_id: str, status: str) -> dict | None:
        self._exec("UPDATE agents SET status=? WHERE id=?", (status, agent_id))
        return self.get_agent(agent_id)

    # ---------------------------------------------------------------- tools
    def create_tool(self, name: str, description: str = "", sensitivity: str = "MEDIUM",
                    destructive: bool = False, enabled: bool = True) -> dict:
        tid = new_id("tool")
        self._exec("INSERT INTO tools(id,name,description,sensitivity,destructive,enabled,created_at) VALUES (?,?,?,?,?,?,?)",
                   (tid, name, description, sensitivity, int(destructive), int(enabled), self.clock()))
        return self.get_tool(tid)

    def get_tool(self, tool_id: str) -> dict | None:
        return self._one("SELECT * FROM tools WHERE id=?", (tool_id,))

    def get_tool_by_name(self, name: str) -> dict | None:
        return self._one("SELECT * FROM tools WHERE name=?", (name,))

    def list_tools(self) -> list[dict]:
        return self._q("SELECT * FROM tools ORDER BY name")

    def set_tool_enabled(self, tool_id: str, enabled: bool) -> dict | None:
        self._exec("UPDATE tools SET enabled=? WHERE id=?", (int(enabled), tool_id))
        return self.get_tool(tool_id)

    # ------------------------------------------------------------- policies
    def policy_set_version(self) -> int:
        with self._lock:
            return int(self.conn.execute("SELECT value FROM meta WHERE key='policy_set_version'").fetchone()[0])

    def _bump_policy_set(self) -> None:
        self.conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key='policy_set_version'")

    def create_policy(self, name: str, rule: dict, priority: int = 100, enabled: bool = True,
                      changed_by: str = "system") -> dict:
        pid = new_id("pol")
        now = self.clock()
        with self._lock:
            self.conn.execute("INSERT INTO policies(id,name,rule_json,priority,enabled,version,updated_at) VALUES (?,?,?,?,?,1,?)",
                              (pid, name, json.dumps(rule), priority, int(enabled), now))
            self.conn.execute("INSERT INTO policy_history(policy_id,version,rule_json,priority,enabled,changed_by,changed_at) VALUES (?,?,?,?,?,?,?)",
                              (pid, 1, json.dumps(rule), priority, int(enabled), changed_by, now))
            self._bump_policy_set()
            self.conn.commit()
        return self.get_policy(pid)

    def update_policy(self, policy_id: str, *, rule: dict | None = None, priority: int | None = None,
                      enabled: bool | None = None, changed_by: str = "system") -> dict | None:
        current = self.get_policy(policy_id)
        if current is None:
            return None
        rule = current["rule"] if rule is None else rule
        priority = current["priority"] if priority is None else priority
        enabled = current["enabled"] if enabled is None else enabled
        version = current["version"] + 1
        now = self.clock()
        with self._lock:
            self.conn.execute("UPDATE policies SET rule_json=?, priority=?, enabled=?, version=?, updated_at=? WHERE id=?",
                              (json.dumps(rule), priority, int(enabled), version, now, policy_id))
            self.conn.execute("INSERT INTO policy_history(policy_id,version,rule_json,priority,enabled,changed_by,changed_at) VALUES (?,?,?,?,?,?,?)",
                              (policy_id, version, json.dumps(rule), priority, int(enabled), changed_by, now))
            self._bump_policy_set()
            self.conn.commit()
        return self.get_policy(policy_id)

    def get_policy(self, policy_id: str) -> dict | None:
        return self._one("SELECT * FROM policies WHERE id=?", (policy_id,))

    def list_policies(self) -> list[dict]:
        return self._q("SELECT * FROM policies ORDER BY priority DESC, name")

    def policy_history(self, policy_id: str) -> list[dict]:
        return self._q("SELECT * FROM policy_history WHERE policy_id=? ORDER BY version", (policy_id,))

    # ------------------------------------------------------ action requests
    def create_action_request(self, **f: Any) -> dict:
        rid = new_id("req")
        now = self.clock()
        self._exec("""INSERT INTO action_requests(id,agent_id,tool_id,tool_name,resource,destination,data_labels,
                      input_summary,arguments_masked,pending_payload,status,decision,risk_score,risk_level,risk_reasons,
                      matched_policy,reason,policy_version,result_json,created_at,updated_at)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (rid, f.get("agent_id"), f.get("tool_id"), f["tool_name"], f.get("resource"), f.get("destination"),
                    json.dumps(f.get("data_labels", [])), f.get("input_summary"), json.dumps(f.get("arguments_masked", {})),
                    json.dumps(f["pending_payload"]) if f.get("pending_payload") is not None else None,
                    f["status"], f["decision"], f.get("risk_score", 0), f.get("risk_level"),
                    json.dumps(f.get("risk_reasons", [])), f.get("matched_policy"), f.get("reason"),
                    f.get("policy_version"), None, now, now))
        return self.get_action_request(rid)

    def update_action_request(self, request_id: str, **f: Any) -> dict | None:
        if not f:
            return self.get_action_request(request_id)
        cols, vals = [], []
        for k, v in f.items():
            cols.append(f"{k}=?")
            vals.append(json.dumps(v) if (k in JSON_COLS and v is not None) else v)
        cols.append("updated_at=?")
        vals.append(self.clock())
        self._exec(f"UPDATE action_requests SET {', '.join(cols)} WHERE id=?", (*vals, request_id))
        return self.get_action_request(request_id)

    def get_action_request(self, request_id: str, include_payload: bool = False) -> dict | None:
        r = self._one("SELECT * FROM action_requests WHERE id=?", (request_id,))
        if r is not None and not include_payload:
            r.pop("pending_payload", None)
        return r

    def list_action_requests(self, *, agent_id: str | None = None, tool_name: str | None = None,
                             decision: str | None = None, status: str | None = None,
                             since: float | None = None, until: float | None = None,
                             limit: int = 200) -> list[dict]:
        where, args = [], []
        for col, val in (("agent_id", agent_id), ("tool_name", tool_name), ("decision", decision), ("status", status)):
            if val:
                where.append(f"{col}=?")
                args.append(val)
        if since is not None:
            where.append("created_at>=?")
            args.append(since)
        if until is not None:
            where.append("created_at<=?")
            args.append(until)
        sql = "SELECT * FROM action_requests"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC LIMIT ?"
        rows = self._q(sql, (*args, int(limit)))
        for r in rows:
            r.pop("pending_payload", None)
        return rows

    def transition_status(self, request_id: str, from_status: str, to_status: str) -> bool:
        """Atomic compare-and-set on status. True only for the single caller that wins."""
        with self._lock:
            cur = self.conn.execute("UPDATE action_requests SET status=?, updated_at=? WHERE id=? AND status=?",
                                    (to_status, self.clock(), request_id, from_status))
            self.conn.commit()
            return cur.rowcount == 1

    def stats(self) -> dict:
        with self._lock:
            rows = self.conn.execute("SELECT decision, status, COUNT(*) FROM action_requests GROUP BY decision, status").fetchall()
        out = {"total": 0, "allowed": 0, "denied": 0, "awaiting_approval": 0, "executed": 0, "by_status": {}}
        for decision, status, n in rows:
            out["total"] += n
            out["by_status"][status] = out["by_status"].get(status, 0) + n
            if decision == "ALLOW":
                out["allowed"] += n
            elif decision == "DENY":
                out["denied"] += n
            if status == "PENDING_APPROVAL":
                out["awaiting_approval"] += n
            if status == "EXECUTED":
                out["executed"] += n
        return out

    # ------------------------------------------------------------ approvals
    def create_approval(self, action_request_id: str, policy_version: int, ttl_seconds: int) -> dict:
        aid = new_id("apr")
        now = self.clock()
        self._exec("INSERT INTO approvals(id,action_request_id,status,policy_version,created_at,expires_at) VALUES (?,?,?,?,?,?)",
                   (aid, action_request_id, "PENDING", policy_version, now, now + ttl_seconds))
        return self.get_approval(aid)

    def get_approval(self, approval_id: str) -> dict | None:
        return self._one("SELECT * FROM approvals WHERE id=?", (approval_id,))

    def list_approvals(self, status: str | None = None) -> list[dict]:
        if status:
            return self._q("SELECT * FROM approvals WHERE status=? ORDER BY created_at DESC", (status,))
        return self._q("SELECT * FROM approvals ORDER BY created_at DESC")

    def approvals_for_request(self, request_id: str) -> list[dict]:
        return self._q("SELECT * FROM approvals WHERE action_request_id=? ORDER BY created_at", (request_id,))

    def decide_approval(self, approval_id: str, *, status: str, reviewer: str | None, decision: str | None,
                        reason: str | None) -> dict | None:
        """Atomically move a PENDING approval to a final status. Returns None if it was not pending."""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE approvals SET status=?, reviewer=?, decision=?, reason=?, decided_at=? WHERE id=? AND status='PENDING'",
                (status, reviewer, decision, reason, self.clock(), approval_id))
            self.conn.commit()
            if cur.rowcount != 1:
                return None
        return self.get_approval(approval_id)

    # ---------------------------------------------------------------- audit
    def add_audit(self, event_type: str, actor: str, request_id: str | None, details: dict) -> None:
        self._exec("INSERT INTO audit_events(event_type,actor,request_id,details,timestamp) VALUES (?,?,?,?,?)",
                   (event_type, actor, request_id, json.dumps(details, default=str), self.clock()))

    def list_audit(self, request_id: str | None = None, limit: int = 500) -> list[dict]:
        if request_id:
            return self._q("SELECT * FROM audit_events WHERE request_id=? ORDER BY id", (request_id,))
        return self._q("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (int(limit),))
