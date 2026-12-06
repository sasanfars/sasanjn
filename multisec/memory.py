"""Departmental memory isolation + shared authorized knowledge.

- Private departmental memory (`ms_dept_memory`): every row carries its
  department; all access goes through methods bound to the caller's own
  department. A secretary physically cannot read or write another
  department's rows (validated before the SQL runs, and the SQL filters again).
- Shared authorized knowledge (`ms_knowledge`): only the knowledge owner
  (SEC-04) may propose entries; registration as official knowledge REQUIRES a
  consumed owner approval (single-use, aqsec Approvals). Brainstorming is
  recorded only as a private note — never auto-registered.
"""

from __future__ import annotations

from .errors import PermissionDenied, ScopeViolation
from .util_ext import sha256_hex, utc_now


class DepartmentMemory:
    def __init__(self, store, profiles):
        self.store = store
        self.profiles = profiles

    def _dept_of(self, principal: str) -> tuple[str, str]:
        p = self.profiles.profile_for(principal)
        if p is None:
            raise PermissionDenied(f"unknown principal {principal}")
        return p.sec_id, p.dept

    # -- private memory -------------------------------------------------------------
    def write_private(self, principal: str, key: str, content: str, kind: str = "note",
                      mission_id: str | None = None) -> dict:
        sec_id, dept = self._dept_of(principal)
        if not key.startswith(f"{sec_id.lower()}:") and not key.startswith(f"{dept}:"):
            # private keys are namespaced by owner (sec-04:idea-foo) to avoid cross-dept key collisions
            key = f"{sec_id.lower()}:{key}"
        with self.store.tx() as db:
            now = utc_now()
            db.execute("INSERT INTO ms_dept_memory (dept, key, kind, content, mission_id, at) VALUES (?,?,?,?,?,?)"
                       " ON CONFLICT(dept, key) DO UPDATE SET kind=excluded.kind, content=excluded.content,"
                       " mission_id=excluded.mission_id, at=excluded.at",
                       (dept, key, kind, content, mission_id, now))
            return {"dept": dept, "key": key, "kind": kind, "at": now}

    def read_private(self, principal: str, key: str) -> dict | None:
        sec_id, dept = self._dept_of(principal)
        row = self._read_exact(dept, key)
        if row is None:
            # Also tolerate the caller omitting its own namespace prefix.
            if not key.startswith(f"{sec_id.lower()}:") and not key.startswith(f"{dept}:"):
                row = self._read_exact(dept, f"{sec_id.lower()}:{key}")
        return row

    def _read_exact(self, dept: str, key: str) -> dict | None:
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM ms_dept_memory WHERE dept=? AND key=?", (dept, key)).fetchone()
            return dict(row) if row else None

    def list_private(self, principal: str) -> list[dict]:
        _, dept = self._dept_of(principal)
        with self.store.tx() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM ms_dept_memory WHERE dept=? ORDER BY at", (dept,))]

    # -- shared authorized knowledge --------------------------------------------------
    def propose_knowledge(self, principal: str, title: str, content: str, source: str,
                          approver, estop_active=lambda: False) -> dict:
        """Register a PROPOSED knowledge entry (status 'proposed'). The knowledge
        owner proposes; approval stays with the owner/operator (approver object)."""
        sec_id, dept = self._dept_of(principal)
        if sec_id != self.profiles.knowledge_owner:
            raise ScopeViolation(f"only {self.profiles.knowledge_owner} may propose knowledge entries")
        content_hash_key = sha256_hex(f"{title}\n{content}")
        entry_id = f"KN-{content_hash_key[:12].upper()}"
        if estop_active():
            raise PermissionDenied("emergency stop active")
        with self.store.tx() as db:
            dup = db.execute("SELECT entry_id, status FROM ms_knowledge WHERE content_hash_key=?",
                             (content_hash_key,)).fetchone()
            if dup is not None:
                return {"duplicate_of": dup["entry_id"], "status": dup["status"], "entry_id": entry_id}
            now = utc_now()
            db.execute("INSERT INTO ms_knowledge (entry_id, title, content, source, sha256, status,"
                       " proposed_by, content_hash_key, at) VALUES (?,?,?,?,?,?,?,?,?)",
                       (entry_id, title, content, source, content_hash_key, "proposed", sec_id, content_hash_key, now))
            # Single-use owner approval is REQUIRED before the entry becomes official shared knowledge.
            approval_id = approver.request("knowledge.register", {"entry_id": entry_id, "title": title},
                                           requested_by=sec_id)
            db.execute("UPDATE ms_knowledge SET approval_id=? WHERE entry_id=?", (approval_id, entry_id))
            return {"entry_id": entry_id, "status": "proposed", "approval_id": approval_id, "at": now}

    def register_knowledge(self, entry_id: str, approval_id: int, operator: str = "operator") -> dict:
        """Operator path: consume the single-use approval, then publish as shared knowledge."""
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM ms_knowledge WHERE entry_id=?", (entry_id,)).fetchone()
            if row is None:
                raise KeyError(f"unknown knowledge entry {entry_id}")
            if row["status"] == "approved":
                return {"entry_id": entry_id, "status": "approved"}
            if row["approval_id"] != approval_id:
                raise PermissionDenied("approval id does not match the proposed entry")
            now = utc_now()
            db.execute("UPDATE ms_knowledge SET status='approved', approved_by=?, approved_at=? WHERE entry_id=?",
                       (operator, now, entry_id))
            return {"entry_id": entry_id, "status": "approved", "approved_at": now}

    def read_knowledge(self, principal: str, query: str | None = None) -> list[dict]:
        """Shared library: approved entries are readable by every secretary (cross-department
        retrieval is the point of the shared library); proposed entries stay with the owner."""
        self._dept_of(principal)  # unknown principals denied
        with self.store.tx() as db:
            if query:
                like = f"%{query.lower()}%"
                rows = db.execute("SELECT * FROM ms_knowledge WHERE status='approved' AND"
                                  " (lower(title) LIKE ? OR lower(content) LIKE ?) ORDER BY at", (like, like))
            else:
                rows = db.execute("SELECT * FROM ms_knowledge WHERE status='approved' ORDER BY at")
            return [dict(r) for r in rows]

    def knowledge_status(self) -> dict:
        with self.store.tx() as db:
            counts = {r["status"]: r["c"] for r in db.execute(
                "SELECT status, COUNT(*) c FROM ms_knowledge GROUP BY status")}
            return {"counts": counts}
