"""Module E: Mission lifecycle (Secretary tracking projection).

States: created -> authorized -> assigned -> running -> (waiting-human |
temporarily-unobservable) -> completed | failed -> evidence-received ->
independently-accepted.

- Completion (an agent's report) and acceptance (an independent review) are
  different states held by different principals.
- `independently-accepted` requires: state evidence-received, at least one
  evidence item whose SHA-256 the Secretary computed, and a reviewer who is
  neither the assignee nor the creator of the completion claim.
- Authority stays with the Hub / Agent-Memory; every transition is mirrored to
  Agent-Memory (or its durable outbox) and divergence is reported.
"""

from __future__ import annotations

import json
import re

from .security import audit_append
from .util import epoch, utc_now

STATES = ["created", "authorized", "assigned", "running", "waiting-human", "temporarily-unobservable",
          "completed", "failed", "evidence-received", "independently-accepted"]

TRANSITIONS = {
    "created": {"authorized", "failed"},
    "authorized": {"assigned", "failed"},
    "assigned": {"running", "waiting-human", "failed"},
    "running": {"waiting-human", "temporarily-unobservable", "completed", "failed"},
    "waiting-human": {"running", "failed", "temporarily-unobservable"},
    "temporarily-unobservable": {"running", "waiting-human", "completed", "failed"},
    "completed": {"evidence-received", "failed"},
    "failed": {"evidence-received"},
    "evidence-received": {"independently-accepted", "failed"},
    "independently-accepted": set(),
}
ACTION_FOR = {
    "authorized": "mission.authorize", "assigned": "mission.assign", "running": "mission.start",
    "waiting-human": "mission.human", "temporarily-unobservable": "mission.start", "completed": "mission.complete",
    "failed": "mission.fail", "evidence-received": "mission.evidence", "independently-accepted": "mission.accept",
}
MISSION_ID_RE = re.compile(r"^AQ-[A-Z0-9]+(?:-[A-Z0-9]+)*$")


class MissionError(Exception):
    pass


class Missions:
    def __init__(self, store, permissions, memory=None, events=None, unobservable_after: float = 3600):
        self.store = store
        self.permissions = permissions
        self.memory = memory
        self.events = events or (lambda *a, **k: None)
        self.unobservable_after = unobservable_after

    def create(self, mission_id: str, title: str, actor: str, project: str = "", hub_ref: str = "") -> dict:
        if not MISSION_ID_RE.match(mission_id or "") or len(mission_id) > 150:
            raise MissionError("invalid mission id")
        if not title or len(title) > 300:
            raise MissionError("invalid title")
        if not self.permissions.allowed(actor, "mission.create"):
            raise MissionError("not permitted")
        with self.store.tx() as db:
            if db.execute("SELECT 1 FROM missions WHERE mission_id=?", (mission_id,)).fetchone():
                row = db.execute("SELECT * FROM missions WHERE mission_id=?", (mission_id,)).fetchone()
                if row["title"] != title:
                    raise MissionError("conflict: mission id exists with a different title")
                return dict(row) | {"idempotent": True}
            now = utc_now()
            db.execute("INSERT INTO missions (mission_id, title, project, state, authority, hub_ref, created_by, evidence,"
                       " created_at, updated_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (mission_id, title, project or mission_id.split("-")[1], "created", "hub", hub_ref, actor, "[]",
                        now, now, epoch()))
            db.execute("INSERT INTO mission_events (mission_id, from_state, to_state, actor, reason, at) VALUES (?,?,?,?,?,?)",
                       (mission_id, None, "created", actor, "create", now))
            audit_append(db, actor, "mission.create", mission_id, {"title": title})
        self._mirror(mission_id)
        return self.get(mission_id)

    def get(self, mission_id: str) -> dict:
        row = self.store.one("SELECT * FROM missions WHERE mission_id=?", (mission_id,))
        if not row:
            raise MissionError("unknown mission")
        row["evidence"] = json.loads(row["evidence"] or "[]")
        row["completion_claim"] = json.loads(row["completion_claim"]) if row["completion_claim"] else None
        return row

    def list(self) -> list[dict]:
        return [self.get(r["mission_id"]) for r in self.store.query("SELECT mission_id FROM missions ORDER BY updated_at DESC")]

    def events_for(self, mission_id: str) -> list[dict]:
        return self.store.query("SELECT * FROM mission_events WHERE mission_id=? ORDER BY id", (mission_id,))

    def transition(self, mission_id: str, to_state: str, actor: str, reason: str = "", assignee: str | None = None,
                   reviewer: str | None = None, claim: dict | None = None, evidence: list[dict] | None = None,
                   expected_version: int | None = None) -> dict:
        if to_state not in STATES:
            raise MissionError("invalid state")
        m = self.get(mission_id)
        if expected_version is not None and m["version"] != expected_version:
            raise MissionError("version conflict")
        if to_state not in TRANSITIONS[m["state"]]:
            raise MissionError(f"transition {m['state']} -> {to_state} not allowed")
        action = ACTION_FOR[to_state]
        if not self.permissions.allowed(actor, action):
            raise MissionError(f"{actor} not permitted: {action}")
        updates = {}
        if to_state == "assigned":
            if not assignee:
                raise MissionError("assignee required")
            updates["assignee"] = assignee
        if to_state in ("running", "completed") and actor not in ("operator", m["assignee"], "system"):
            raise MissionError("only the assignee (or operator) can report progress/completion")
        if to_state == "completed":
            updates["completion_claim"] = json.dumps({"by": actor, "claim": (claim or {}), "trusted": False, "at": utc_now()})
        if to_state == "evidence-received":
            ev = evidence or []
            if not ev or not all(_verified_item(e) and self._stored(e["sha256"]) for e in ev):
                raise MissionError("evidence must reference Secretary-hashed, stored archive items")
            updates["evidence"] = json.dumps(m["evidence"] + ev)
        if to_state == "independently-accepted":
            if reviewer and reviewer != actor and actor != "operator":
                raise MissionError("an agent may only accept as itself")
            reviewer = reviewer or actor
            claimant = (m["completion_claim"] or {}).get("by")
            if reviewer in (m["assignee"], claimant) and reviewer is not None:
                raise MissionError("reviewer must be independent of the assignee and the completion claimant")
            if not m["evidence"]:
                raise MissionError("acceptance requires received evidence")
            updates["reviewer"] = reviewer
            updates["accepted_by"] = reviewer
        updates.update({"state": to_state, "updated_at": utc_now(), "last_seen_at": epoch(), "version": m["version"] + 1})
        cols = ", ".join(f"{k}=?" for k in updates)
        with self.store.tx() as db:
            cur = db.execute(f"UPDATE missions SET {cols} WHERE mission_id=? AND version=?",
                             (*updates.values(), mission_id, m["version"]))
            if cur.rowcount != 1:
                raise MissionError("concurrent update; retry")
            ev_sha = (evidence or [{}])[0].get("sha256") if evidence else None
            db.execute("INSERT INTO mission_events (mission_id, from_state, to_state, actor, reason, evidence_sha256, at)"
                       " VALUES (?,?,?,?,?,?,?)", (mission_id, m["state"], to_state, actor, reason[:500], ev_sha, utc_now()))
            audit_append(db, actor, "mission." + to_state, mission_id, {"from": m["state"], "reason": reason[:200]})
        kind = {"completed": "mission-completed", "waiting-human": "human-required", "failed": "error",
                "running": "agent-working", "independently-accepted": "archive-verified",
                "temporarily-unobservable": "error"}.get(to_state)
        if kind:
            self.events(kind, f"{mission_id}: {to_state}", mission_id)
        self._mirror(mission_id)
        return self.get(mission_id)

    def _stored(self, sha: str) -> bool:
        return bool(self.store.one("SELECT 1 x FROM archive_items WHERE sha256=? AND status IN ('stored','duplicate')", (sha,)))

    def heartbeat(self, mission_id: str, actor: str) -> None:
        m = self.get(mission_id)
        if actor not in ("operator", m["assignee"]):
            raise MissionError("heartbeat only from assignee")
        with self.store.tx() as db:
            db.execute("UPDATE missions SET last_seen_at=? WHERE mission_id=?", (epoch(), mission_id))

    def sweep_unobservable(self, now: float | None = None) -> list[str]:
        now = now if now is not None else epoch()
        moved = []
        for r in self.store.query("SELECT mission_id, last_seen_at FROM missions WHERE state='running'"):
            if r["last_seen_at"] is not None and now - r["last_seen_at"] > self.unobservable_after:
                self.transition(r["mission_id"], "temporarily-unobservable", "system", "no heartbeat")
                moved.append(r["mission_id"])
        return moved

    def _mirror(self, mission_id: str):
        if not self.memory:
            return
        try:
            m = self.get(mission_id)
            from .memory import mirror_evidence
            # RC2.3 (D1): the snapshot carries the mission version (the CAS column) as its ordering key
            self.memory.mirror_mission(mission_id, m["title"], m["assignee"] or "", m["state"], mirror_evidence(m),
                                       version=m["version"])
        except Exception:
            pass  # mirror failure must not lose the transition; outbox handles unavailability

    def divergence(self) -> list[dict]:
        """Compare with Agent-Memory (authority) and report differences; never auto-resolve."""
        out = []
        if not self.memory or not self.memory.available:
            return out
        from .memory import STATE_MAP
        for m in self.list():
            am = self.memory.get_mission(m["mission_id"])
            if am.get("status") in (None, "NOT_FOUND"):
                out.append({"mission_id": m["mission_id"], "issue": "missing in Agent-Memory"})
            elif am.get("status") != STATE_MAP[m["state"]]:
                out.append({"mission_id": m["mission_id"], "issue": "status differs",
                            "agent_memory": am.get("status"), "secretary": m["state"]})
        return out


def _verified_item(e: dict) -> bool:
    sha = e.get("sha256")
    return bool(e.get("computed_by_secretary")) and isinstance(sha, str) and len(sha) == 64
