"""Implementation-enforced department scoping for the five secretary profiles.

This is NOT prompt/instruction-based: every call passes a principal, the
permission check consults SECRETARY-PROFILES.json, and every department-targeted
action additionally verifies that the caller owns the target department.
Unknown principal + unknown action + unknown department all DENY (fail-closed).
"""

from __future__ import annotations

from .errors import ArtifactConflict, PermissionDenied, UnknownPrincipal
from .profiles import ProfileSet
from .util_ext import utc_now

# Actions whose first argument-like target is a department and therefore require scope match.
DEPT_SCOPED = {
    "mission.create", "mission.assign", "mission.complete", "mission.fail", "mission.escalate",
    "memory.write.private", "memory.read.private", "dev.assign", "dev.checkpoint",
    "api.evaluate", "api.recommend", "product.qa.coordinate", "product.register",
    "report.publish", "knowledge.propose", "knowledge.read", "message.send",
}
# Cross-department coordination actions held by SEC-00 only.
COORDINATOR_ACTIONS = {
    "mission.coordinate", "resources.allocate", "conflict.resolve", "report.consolidate",
    "estop.raise", "escalation.owner",
}


class DepartmentPermissions:
    """Fail-closed department-scoped permission core for secretary principals."""

    def __init__(self, profiles: ProfileSet):
        self.profiles = profiles
        self._locks_seen: dict[str, str] = {}

    # -- core check -----------------------------------------------------------------
    def allowed(self, principal: str, action: str, target_dept: str | None = None) -> bool:
        p = self.profiles.profile_for(principal)
        if p is None:
            return False  # unknown principal -> deny
        if action not in p.permissions:
            return False  # unknown / ungranted action -> deny
        if action in COORDINATOR_ACTIONS and p.sec_id != "SEC-00":
            return False
        if target_dept is not None and action in DEPT_SCOPED and target_dept != p.dept:
            return False  # department-targeted actions never cross departments
        return True

    def require(self, principal: str, action: str, target_dept: str | None = None) -> None:
        """allowed() or raise PermissionDenied (caller must audit the denial)."""
        if not self.allowed(principal, action, target_dept):
            raise PermissionDenied(f"{principal} may not perform {action}"
                                   + (f" on dept {target_dept}" if target_dept else ""))

    def require_message(self, from_sec: str, to_sec: str) -> None:
        sender = self.profiles.secretaries.get(from_sec)
        if sender is None or to_sec not in self.profiles.secretaries:
            raise UnknownPrincipal(f"unknown secretary in message path: {from_sec} -> {to_sec}")
        if to_sec == from_sec:
            raise PermissionDenied("self-messages are refused")
        if to_sec not in sender.can_talk_to:
            raise PermissionDenied(f"{from_sec} is not authorized to message {to_sec} "
                                   "(communication matrix)")

    # -- artifact write locks (duplicate/conflict prevention) ------------------------
    def seed_locks(self, store) -> int:
        """Insert profile-declared ownership. Existing rows are kept (idempotent)."""
        now = utc_now()
        n = 0
        with store.tx() as db:
            for key, dept, source in self.profiles.seed_locks():
                p = self.profiles.by_dept[dept]
                cur = db.execute(
                    "INSERT OR IGNORE INTO ms_artifact_locks (artifact_key, dept, sec_id, source, at) "
                    "VALUES (?,?,?,?,?)", (key, dept, p.sec_id, source, now))
                n += int(cur.rowcount or 0)
        return n

    def claim(self, store, principal: str, artifact_key: str, source: str = "runtime") -> str:
        """Claim a write lock on an artifact. Profile ownership always wins.
        Raises ArtifactConflict (recorded by the kernel) on foreign claims."""
        p = self.profiles.profile_for(principal)
        if p is None:
            raise UnknownPrincipal(principal)
        with store.tx() as db:
            row = db.execute("SELECT dept, sec_id, source FROM ms_artifact_locks WHERE artifact_key=?",
                             (artifact_key,)).fetchone()
            if row is not None:
                if row["dept"] == p.dept:
                    return "owned"
                raise ArtifactConflict(
                    f"{p.sec_id} cannot claim '{artifact_key}': owned by {row['sec_id']} ({row['dept']})")
            # Unknown artifact: first claim wins, recorded as runtime ownership.
            db.execute("INSERT INTO ms_artifact_locks (artifact_key, dept, sec_id, source, at) VALUES (?,?,?,?,?)",
                       (artifact_key, p.dept, p.sec_id, source, utc_now()))
        return "claimed"

    def check_writable(self, store, principal: str, artifact_key: str) -> None:
        """Read-only check used before every artifact write operation."""
        p = self.profiles.profile_for(principal)
        if p is None:
            raise UnknownPrincipal(principal)
        with store.tx() as db:
            row = db.execute("SELECT dept, sec_id FROM ms_artifact_locks WHERE artifact_key=?",
                             (artifact_key,)).fetchone()
            if row is not None and row["dept"] != p.dept:
                raise ArtifactConflict(
                    f"{p.sec_id} may not write '{artifact_key}': owned by {row['sec_id']} ({row['dept']})")

    def owner_of(self, store, artifact_key: str) -> str | None:
        with store.tx() as db:
            row = db.execute("SELECT sec_id FROM ms_artifact_locks WHERE artifact_key=?",
                             (artifact_key,)).fetchone()
            return row["sec_id"] if row else None
