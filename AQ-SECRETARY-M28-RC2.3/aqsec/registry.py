"""Module A: Agent Registry.

Status ladder follows report 09 §8.4 (Registered, Installed, Connected,
Available, Authenticated, Model-ready, Mission-ready, Executing, Completed,
Blocked, Offline) plus UNVERIFIED / MANUAL_ONLY / UNSUPPORTED.

Rule: an agent is never assumed connected. Any status at or above
"connected" requires evidence (a probe result or an evidence file whose
SHA-256 the Secretary computed itself). Seeded/historical claims are stored
with verified=0 and shown as such.
"""

from __future__ import annotations

import json

from .security import audit_append
from .util import utc_now

STATUSES = [
    "unverified", "registered", "installed", "connected", "available", "authenticated",
    "model-ready", "mission-ready", "executing", "completed", "blocked", "offline",
    "manual-only", "unsupported",
]
NEEDS_EVIDENCE = {"connected", "available", "authenticated", "model-ready", "mission-ready", "executing", "completed"}
CHANNEL_KINDS = {"mcp-stdio", "uaf-queue", "drive", "github", "local-fs", "browser", "manual", "api", "cli"}


class RegistryError(Exception):
    pass


class Registry:
    def __init__(self, store, permissions):
        self.store = store
        self.permissions = permissions

    # -- seeding -----------------------------------------------------------
    def seed(self, agents: list[dict]) -> int:
        """Insert seed entries that do not exist yet. Never overwrites live data."""
        added = 0
        with self.store.tx() as db:
            for a in agents:
                self._validate(a)
                exists = db.execute("SELECT 1 FROM agents WHERE agent_id=?", (a["agent_id"],)).fetchone()
                if exists:
                    continue
                status = a.get("status", "registered")
                if status in NEEDS_EVIDENCE:
                    status = "unverified"  # seeds are claims, not evidence
                db.execute(
                    "INSERT INTO agents VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?)",
                    (a["agent_id"], a["display"], a.get("kind", "agent"), json.dumps(a.get("channels", [])),
                     json.dumps(a.get("tools", [])), json.dumps(a.get("capabilities", [])),
                     json.dumps(a.get("limits", {})), a.get("permissions_profile", "none"), status,
                     json.dumps({"historical_claims": a.get("historical_claims", [])}), a.get("notes", ""),
                     utc_now()))
                audit_append(db, "system", "agent.seed", a["agent_id"], {"status": status})
                added += 1
        self.refresh_permissions()
        return added

    def refresh_permissions(self):
        rows = self.store.query("SELECT agent_id, permissions_profile FROM agents")
        self.permissions.agent_profiles = {r["agent_id"]: r["permissions_profile"] for r in rows}

    @staticmethod
    def _validate(a: dict):
        if not isinstance(a.get("agent_id"), str) or not a["agent_id"] or len(a["agent_id"]) > 64:
            raise RegistryError("invalid agent_id")
        if a["agent_id"].lower() in ("operator", "system", "browser", "inbox"):
            raise RegistryError("reserved principal id")
        for ch in a.get("channels", []):
            if ch.get("kind") not in CHANNEL_KINDS:
                raise RegistryError(f"invalid channel kind for {a['agent_id']}")
        if a.get("status", "registered") not in STATUSES:
            raise RegistryError("invalid status")

    # -- reads ---------------------------------------------------------------
    def list(self) -> list[dict]:
        rows = self.store.query("SELECT * FROM agents ORDER BY agent_id")
        for r in rows:
            for k in ("channels", "tools", "capabilities", "limits", "status_evidence"):
                r[k] = json.loads(r[k]) if r[k] else None
        return rows

    def get(self, agent_id: str) -> dict:
        for r in self.list():
            if r["agent_id"] == agent_id:
                return r
        raise RegistryError("unknown agent")

    def history(self, agent_id: str) -> list[dict]:
        return self.store.query("SELECT * FROM agent_status_history WHERE agent_id=? ORDER BY id", (agent_id,))

    # -- status updates --------------------------------------------------------
    def set_status(self, agent_id: str, status: str, actor: str, evidence: dict | None = None) -> dict:
        """evidence = {"kind": "probe"|"file", "sha256": <computed by Secretary>, "ref": str}."""
        if status not in STATUSES:
            raise RegistryError("invalid status")
        if not self.permissions.allowed(actor, "agent.status.update"):
            raise RegistryError("not permitted")
        verified = 0
        if status in NEEDS_EVIDENCE:
            if not evidence or evidence.get("kind") not in ("probe", "file") or not _is_sha(evidence.get("sha256")):
                raise RegistryError("evidence required for status " + status)
            if not evidence.get("computed_by_secretary"):
                raise RegistryError("evidence hash must be computed by the Secretary, not supplied by an agent")
            verified = 1
        with self.store.tx() as db:
            row = db.execute("SELECT status FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            if not row:
                raise RegistryError("unknown agent")
            db.execute("UPDATE agents SET status=?, verified=?, status_evidence=?, updated_at=? WHERE agent_id=?",
                       (status, verified, json.dumps(evidence or {}), utc_now(), agent_id))
            db.execute("INSERT INTO agent_status_history (agent_id, old, new, verified, evidence_sha256, evidence_ref, actor, at)"
                       " VALUES (?,?,?,?,?,?,?,?)",
                       (agent_id, row["status"], status, verified, (evidence or {}).get("sha256"),
                        (evidence or {}).get("ref"), actor, utc_now()))
            audit_append(db, actor, "agent.status", agent_id, {"from": row["status"], "to": status, "verified": verified})
        return self.get(agent_id)

    def channels_for(self, agent_id: str) -> list[dict]:
        return self.get(agent_id)["channels"] or []


def _is_sha(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
