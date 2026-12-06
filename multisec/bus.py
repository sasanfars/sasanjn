"""Cross-secretary communication bus with an enforced communication matrix.

Messages are durable rows (ms_messages). The communication matrix from
SECRETARY-PROFILES.json decides who may talk to whom; SEC-00 always receives
escalations. Delivery happens on kernel tick (state pending -> delivered).
"""

from __future__ import annotations

from .errors import PermissionDenied
from .util_ext import utc_now

KINDS = ("request", "report", "escalation", "handoff", "conflict")


class SecretaryBus:
    def __init__(self, store, profiles, permissions):
        self.store = store
        self.profiles = profiles
        self.perms = permissions

    def send(self, from_sec: str, to_sec: str, kind: str, subject: str, payload: dict | None = None) -> int:
        if kind not in KINDS:
            raise ValueError(f"invalid message kind {kind}")
        if from_sec == "operator":
            pass  # the owner may message any secretary
        else:
            self.perms.require_message(from_sec, to_sec)
        if kind == "escalation" and to_sec != "SEC-00":
            raise PermissionDenied("escalations are always addressed to SEC-00")
        with self.store.tx() as db:
            now = utc_now()
            cur = db.execute("INSERT INTO ms_messages (from_sec, to_sec, kind, subject, payload, state,"
                             " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                             (from_sec, to_sec, kind, subject, _dumps(payload or {}), "pending", now, now))
            return int(cur.lastrowid)

    def deliver_pending(self) -> int:
        with self.store.tx() as db:
            now = utc_now()
            cur = db.execute("UPDATE ms_messages SET state='delivered', updated_at=? WHERE state='pending'", (now,))
            return int(cur.rowcount or 0)

    def inbox(self, sec_id: str) -> list[dict]:
        with self.store.tx() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM ms_messages WHERE to_sec=? ORDER BY id", (sec_id,))]

    def reply(self, message_id: int, from_sec: str, reply: str) -> None:
        with self.store.tx() as db:
            row = db.execute("SELECT to_sec FROM ms_messages WHERE id=?", (message_id,)).fetchone()
            if row is None or row["to_sec"] != from_sec:
                raise PermissionDenied("only the addressed secretary may reply")
            db.execute("UPDATE ms_messages SET reply=?, state='resolved', updated_at=? WHERE id=?",
                       (reply, utc_now(), message_id))

    def list(self, state: str | None = None) -> list[dict]:
        with self.store.tx() as db:
            if state:
                return [dict(r) for r in db.execute(
                    "SELECT * FROM ms_messages WHERE state=? ORDER BY id", (state,))]
            return [dict(r) for r in db.execute("SELECT * FROM ms_messages ORDER BY id")]


def _dumps(obj) -> str:
    import json
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)
