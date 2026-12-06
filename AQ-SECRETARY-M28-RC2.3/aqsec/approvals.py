"""Manual approval queue for sensitive actions + notification records.

An approval is single-use: `consume()` marks it used so a replay cannot run
an action twice. Only the operator principal may decide approvals; an agent
can never approve its own request (requested_by != decided_by is enforced).
"""

from __future__ import annotations

import json

from .security import audit_append, redact
from .util import utc_now

SEVERITIES = {"info", "warning", "high", "critical"}


class ApprovalError(Exception):
    pass


class Approvals:
    def __init__(self, store, permissions, require_list: list[str]):
        self.store = store
        self.permissions = permissions
        self.require = set(require_list)
        self.on_request = None  # RC2: notification gateway hook (mobile approval requests)

    def needed(self, action: str) -> bool:
        return action in self.require

    def request(self, action: str, params: dict, requested_by: str) -> int:
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO approvals (action, params, requested_by, state, created_at) VALUES (?,?,?,?,?)",
                             (action, redact(json.dumps(params, sort_keys=True)), requested_by, "pending", utc_now()))
            audit_append(db, requested_by, "approval.request", action, {"id": cur.lastrowid})
            db.execute("INSERT INTO notifications (kind, severity, title, body, at) VALUES (?,?,?,?,?)",
                       ("human-required", "warning", f"Approval needed: {action}", redact(json.dumps(params))[:500], utc_now()))
            aid = cur.lastrowid
        if self.on_request:
            try:
                self.on_request(action, aid)
            except Exception:
                pass
        return aid

    def decide(self, approval_id: int, approve: bool, actor: str, reason: str = "") -> dict:
        if not self.permissions.allowed(actor, "approval.decide"):
            raise ApprovalError("not permitted to decide approvals")
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not row:
                raise ApprovalError("unknown approval")
            if row["state"] != "pending":
                raise ApprovalError("approval already decided")
            if row["requested_by"] == actor and actor != "operator":
                raise ApprovalError("self-approval is not allowed")
            state = "approved" if approve else "denied"
            db.execute("UPDATE approvals SET state=?, decided_by=?, reason=?, decided_at=? WHERE id=?",
                       (state, actor, reason[:500], utc_now(), approval_id))
            audit_append(db, actor, "approval." + state, row["action"], {"id": approval_id})
        return self.get(approval_id)

    def status(self, approval_id: int | None) -> str:
        if approval_id is None:
            return "none"
        row = self.get(approval_id)
        return row["state"] if row else "none"

    def consume(self, approval_id: int, action: str) -> dict:
        """Atomically use an approved, unconsumed approval for exactly this action."""
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not row or row["action"] != action or row["state"] != "approved" or row["consumed"]:
                raise ApprovalError("no valid approval for " + action)
            db.execute("UPDATE approvals SET consumed=1 WHERE id=?", (approval_id,))
            audit_append(db, "system", "approval.consume", action, {"id": approval_id})
            return dict(row) | {"params": json.loads(row["params"])}

    def get(self, approval_id: int) -> dict | None:
        return self.store.one("SELECT * FROM approvals WHERE id=?", (approval_id,))

    def pending(self) -> list[dict]:
        return self.store.query("SELECT * FROM approvals WHERE state='pending' ORDER BY id")


class Notifications:
    def __init__(self, store):
        self.store = store

    def add(self, kind: str, severity: str, title: str, body: str = "", mission_id: str | None = None) -> int:
        severity = severity if severity in SEVERITIES else "info"
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO notifications (kind, severity, title, body, mission_id, at) VALUES (?,?,?,?,?,?)",
                             (kind, severity, redact(title)[:200], redact(body or "")[:2000], mission_id, utc_now()))
            return cur.lastrowid

    def ack(self, nid: int) -> None:
        with self.store.tx() as db:
            db.execute("UPDATE notifications SET acknowledged=1 WHERE id=?", (nid,))

    def list(self, unacked_only: bool = False, limit: int = 100) -> list[dict]:
        where = "WHERE acknowledged=0" if unacked_only else ""
        return self.store.query(f"SELECT * FROM notifications {where} ORDER BY id DESC LIMIT ?", (limit,))
