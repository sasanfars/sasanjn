"""Department mission queues with duplicate prevention and bounded backpressure.

Queues are per-department views over shared additive tables (ms_missions /
ms_jobs) inside ONE SQLite database: physical isolation by construction
(department column + scoped access), one shared durable store for restart
recovery. Duplicate missions are refused via UNIQUE(idem_key); queue depth is
capped per department (backpressure refuses instead of growing silently).
"""

from __future__ import annotations

import sqlite3

from .errors import Backpressure, DuplicateMission, KernelStopped, ScopeViolation, UnknownPrincipal
from .util_ext import utc_now

VALID_STATES = ("created", "queued", "assigned", "running", "waiting-human", "completed", "failed", "blocked", "estopped")


class Queues:
    def __init__(self, store, permissions, profiles, max_depth: int):
        self.store = store
        self.perms = permissions
        self.profiles = profiles
        self.max_depth = max_depth

    # -- missions -----------------------------------------------------------------
    def create_mission(self, principal: str, mission_id: str, title: str, project: str = "",
                       agent: str | None = None, priority: str = "normal",
                       idem_key: str | None = None, estop_active=lambda: False) -> dict:
        if estop_active():
            raise KernelStopped("emergency stop is active; mission creation refused")
        p = self.profiles.profile_for(principal)
        if p is None:
            raise UnknownPrincipal(f"unknown principal {principal}")
        # namespace rule: a secretary may only mint missions in its own namespace AQ-SEC01-... etc.
        ns = f"AQ-{p.sec_id.replace('-', '')}-"
        if not mission_id.startswith(ns):
            raise ScopeViolation(f"{p.sec_id} may only create missions prefixed '{ns}', got {mission_id}")
        dept = p.dept
        idem = idem_key or f"{principal}:{mission_id}"
        with self.store.tx() as db:
            row = db.execute("SELECT mission_id, dept FROM ms_missions WHERE idem_key=?", (idem,)).fetchone()
            if row is not None:
                raise DuplicateMission(f"idempotency key '{idem}' already used by mission {row['mission_id']}")
            if db.execute("SELECT 1 FROM ms_missions WHERE mission_id=?", (mission_id,)).fetchone():
                raise DuplicateMission(f"mission id already exists: {mission_id}")
            depth = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE dept=? AND state IN ('queued','running')",
                               (dept,)).fetchone()["c"]
            if depth >= self.max_depth:
                raise Backpressure(f"department {dept} queue full ({depth}/{self.max_depth}); submit refused")
            now = utc_now()
            db.execute(
                "INSERT INTO ms_missions (mission_id, dept, sec_id, title, project, state, agent, priority,"
                " idem_key, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (mission_id, dept, p.sec_id, title, project, "queued", agent, priority, idem, principal, now, now))
            db.execute("INSERT INTO ms_queue_events (mission_id, dept, from_state, to_state, actor, reason, at)"
                       " VALUES (?,?,?,?,?,?,?)", (mission_id, dept, None, "queued", principal, "created", now))
            # on-demand activation of the department runtime
            db.execute("UPDATE ms_secretaries SET state='active', last_activated=COALESCE(last_activated, ?),"
                       " last_active=?, updated_at=? WHERE sec_id=?", (now, now, now, p.sec_id))
        return self.get_mission(mission_id)

    def get_mission(self, mission_id: str) -> dict:
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM ms_missions WHERE mission_id=?", (mission_id,)).fetchone()
            if row is None:
                raise KeyError(f"unknown mission {mission_id}")
            return dict(row)

    def list_missions(self, dept: str | None = None, state: str | None = None) -> list[dict]:
        q = "SELECT * FROM ms_missions WHERE 1=1"
        args: list = []
        if dept:
            q += " AND dept=?"
            args.append(dept)
        if state:
            q += " AND state=?"
            args.append(state)
        q += " ORDER BY created_at"
        with self.store.tx() as db:
            return [dict(r) for r in db.execute(q, args)]

    def transition(self, mission_id: str, to_state: str, actor: str, reason: str = "") -> dict:
        if to_state not in VALID_STATES:
            raise ValueError(f"invalid mission state {to_state}")
        with self.store.tx() as db:
            row = db.execute("SELECT dept, state FROM ms_missions WHERE mission_id=?", (mission_id,)).fetchone()
            if row is None:
                raise KeyError(f"unknown mission {mission_id}")
            now = utc_now()
            db.execute("UPDATE ms_missions SET state=?, updated_at=? WHERE mission_id=?",
                       (to_state, now, mission_id))
            db.execute("INSERT INTO ms_queue_events (mission_id, dept, from_state, to_state, actor, reason, at)"
                       " VALUES (?,?,?,?,?,?,?)", (mission_id, row["dept"], row["state"], to_state, actor, reason, now))
            return self.get_mission(mission_id)

    # -- jobs ---------------------------------------------------------------------
    def enqueue_job(self, dept: str, mission_id: str, kind: str, payload: dict,
                    idem_key: str | None = None, estop_active=lambda: False) -> int:
        if estop_active():
            raise KernelStopped("emergency stop is active; job submission refused")
        with self.store.tx() as db:
            m = db.execute("SELECT dept FROM ms_missions WHERE mission_id=?", (mission_id,)).fetchone()
            if m is None or m["dept"] != dept:
                raise PermissionDenied(f"mission {mission_id} does not belong to department {dept}")
            depth = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE dept=? AND state IN ('queued','running')",
                               (dept,)).fetchone()["c"]
            if depth >= self.max_depth:
                raise Backpressure(f"department {dept} queue full ({depth}/{self.max_depth}); submit refused")
            now = utc_now()
            cur = db.execute(
                "INSERT INTO ms_jobs (dept, mission_id, kind, payload, state, idem_key, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (dept, mission_id, kind, _dumps(payload), "queued", idem_key, now, now))
            return int(cur.lastrowid)

    def lease_jobs(self, dept_limits: dict[str, int], limit: int) -> list[dict]:
        """Lease queued jobs FIFO per department, honouring per-dept concurrency caps."""
        leased: list[dict] = []
        with self.store.tx() as db:
            rows = db.execute("SELECT * FROM ms_jobs WHERE state='queued' ORDER BY job_id").fetchall()
            running: dict[str, int] = {r["dept"]: r["c"] for r in db.execute(
                "SELECT dept, COUNT(*) c FROM ms_jobs WHERE state='running' GROUP BY dept")}
            for row in rows:
                dept = row["dept"]
                cap = int(dept_limits.get(dept, 1))
                if running.get(dept, 0) >= cap:
                    continue
                now = utc_now()
                db.execute("UPDATE ms_jobs SET state='running', started_at=?, updated_at=?, attempts=attempts+1"
                           " WHERE job_id=?", (now, now, row["job_id"]))
                db.execute("UPDATE ms_missions SET state='running', updated_at=? WHERE mission_id=?",
                           (now, row["mission_id"]))
                running[dept] = running.get(dept, 0) + 1
                leased.append(dict(row))
                if len(leased) >= limit:
                    break
        return leased

    def finish_job(self, job_id: int, result: dict, mission_state: str = "completed") -> None:
        with self.store.tx() as db:
            row = db.execute("SELECT mission_id FROM ms_jobs WHERE job_id=?", (job_id,)).fetchone()
            now = utc_now()
            db.execute("UPDATE ms_jobs SET state='done', result=?, finished_at=?, updated_at=? WHERE job_id=?",
                       (_dumps(result), now, now, job_id))
            if row:
                db.execute("UPDATE ms_missions SET state=?, result=?, updated_at=? WHERE mission_id=?",
                           (mission_state, _dumps(result), now, row["mission_id"]))

    def fail_job(self, job_id: int, error: str, mission_state: str = "failed") -> None:
        with self.store.tx() as db:
            row = db.execute("SELECT mission_id FROM ms_jobs WHERE job_id=?", (job_id,)).fetchone()
            now = utc_now()
            db.execute("UPDATE ms_jobs SET state='failed', error=?, finished_at=?, updated_at=? WHERE job_id=?",
                       (error, now, now, job_id))
            if row:
                db.execute("UPDATE ms_missions SET state=?, updated_at=? WHERE mission_id=?",
                           (mission_state, now, row["mission_id"]))

    def wait_job(self, job_id: int, error: str) -> None:
        """Budget/limit exhaustion or unknown outcome: park as waiting-human, never retry blind."""
        with self.store.tx() as db:
            row = db.execute("SELECT mission_id FROM ms_jobs WHERE job_id=?", (job_id,)).fetchone()
            now = utc_now()
            db.execute("UPDATE ms_jobs SET state='waiting-human', error=?, updated_at=? WHERE job_id=?",
                       (error, now, job_id))
            if row:
                db.execute("UPDATE ms_missions SET state='waiting-human', updated_at=? WHERE mission_id=?",
                           (now, row["mission_id"]))

    def checkpoint(self, job_id: int, data: dict) -> None:
        with self.store.tx() as db:
            db.execute("UPDATE ms_jobs SET checkpoint=?, updated_at=? WHERE job_id=?",
                       (_dumps(data), utc_now(), job_id))

    def requeue_inflight(self) -> list[str]:
        """Restart recovery: running jobs are re-queued with attempts preserved (idempotent handlers)."""
        recovered: list[str] = []
        with self.store.tx() as db:
            now = utc_now()
            for row in db.execute("SELECT job_id, mission_id FROM ms_jobs WHERE state='running'").fetchall():
                db.execute("UPDATE ms_jobs SET state='queued', updated_at=? WHERE job_id=?", (now, row["job_id"]))
                db.execute("UPDATE ms_missions SET state='queued', updated_at=? WHERE mission_id=?",
                           (now, row["mission_id"]))
                db.execute("INSERT INTO ms_recovery_events (kind, subject, detail, at) VALUES (?,?,?,?)",
                           ("job-requeued", row["mission_id"], f"job {row['job_id']} recovered after restart", now))
                recovered.append(row["mission_id"])
        return recovered

    def stats(self) -> dict:
        with self.store.tx() as db:
            return {r["dept"]: {"queued": r["q"], "running": r["r"], "done": r["d"], "failed": r["f"],
                                "waiting": r["w"]}
                    for r in db.execute(
                        "SELECT dept, SUM(state='queued') q, SUM(state='running') r, SUM(state='done') d,"
                        " SUM(state='failed') f, SUM(state='waiting-human') w FROM ms_jobs GROUP BY dept")}


def _dumps(obj) -> str:
    import json
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)
