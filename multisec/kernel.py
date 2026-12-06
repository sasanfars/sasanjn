"""Multi-Secretary kernel: ONE lightweight runtime hosting the five logical secretaries.

Composition (all RC2.3 components reused unchanged, imported from aqsec):
- Store          -> verified durable SQLite wrapper (WAL, synchronous=FULL) on the
                    extension's own database file; RC2.3 state stays untouched.
- audit chain    -> aqsec.security.audit_append / audit_verify (hash-chained).
- Approvals      -> aqsec.approvals.Approvals (single-use owner approvals).
- Notifications  -> aqsec.approvals.Notifications.
- intel          -> aqsec.intel.MockProvider (deterministic, offline).
- rss_mb         -> aqsec.ops.rss_mb for resource measurement.

Enforcement (implementation, not instructions): DepartmentPermissions,
artifact write-lock registry, UNIQUE idempotency keys, per-department queue
caps, per-department budgets, latched emergency stop, department namespaced
memory. Restart recovery re-queues in-flight jobs (idempotent handlers).
"""

from __future__ import annotations

import concurrent.futures
import json
import threading
import time
from pathlib import Path

from aqsec.approvals import ApprovalError, Approvals, Notifications
from aqsec.security import Permissions as AqsecPermissions
from aqsec.security import audit_append, audit_verify
from aqsec.store import Store

from .bus import SecretaryBus
from .errors import ArtifactConflict, KernelStopped, MultiSecError
from .memory import DepartmentMemory
from .permissions import DepartmentPermissions
from .profiles import ProfileSet
from .queues import Queues
from .resources import Governor
from .secretaries import HANDLERS
from .util_ext import canonical_json, sha256_hex, utc_now
from .version import MISSION_ID, SCOPE, __version__

DEFAULT_PROFILES = Path(__file__).resolve().parent.parent / "multisec_config" / "SECRETARY-PROFILES.json"


class Kernel:
    def __init__(self, state_dir: str | Path, profiles_path: str | Path = DEFAULT_PROFILES,
                 notifications=True):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.profiles = ProfileSet.from_file(profiles_path)
        self.store = Store(self.state_dir / "multisec.sqlite3")
        with self.store.tx() as db:
            from .store_ext import SCHEMA_MS
            for stmt in SCHEMA_MS:
                db.execute(stmt)
            db.execute("INSERT OR REPLACE INTO meta VALUES ('ms_version', ?)", (__version__,))
            db.execute("INSERT OR REPLACE INTO meta VALUES ('ms_mission_id', ?)", (MISSION_ID,))
            db.execute("INSERT OR REPLACE INTO meta VALUES ('ms_scope', ?)", (SCOPE,))
        self.perms = DepartmentPermissions(self.profiles)
        # approvals core: aqsec Approvals with an operator-only permission core (owner decisions)
        self.approvals = Approvals(self.store, AqsecPermissions({"operator": ["*"]}),
                                   ["knowledge.register", "conflict.resolve", "product.release.authorize",
                                    "resource.allocate.change"])
        self.notifications = Notifications(self.store) if notifications else None
        self.governor = Governor(self.store, self.profiles)
        self.governor.seed_secretaries()
        self.governor.seed_budgets()
        self.perms.seed_locks(self.store)
        self.bus = SecretaryBus(self.store, self.profiles, self.perms)
        self.queues = Queues(self.store, self.perms, self.profiles, self.profiles.runtime["queue_max_depth"])
        self.memory = DepartmentMemory(self.store, self.profiles)
        self.handlers = dict(HANDLERS)
        self._futures: list[concurrent.futures.Future] = []
        self._lock = threading.RLock()
        self.recovery_report = self.recover()

    # ---------- audit + evidence ---------------------------------------------------
    def audit(self, actor: str, action: str, target: str = "", detail=None) -> str:
        with self.store.tx() as db:
            return audit_append(db, actor, action, target, detail)

    def audit_head(self) -> dict:
        with self.store.tx() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY seq")]
            return audit_verify(rows)

    def add_evidence(self, dept: str, mission_id: str | None, kind: str, content: str | dict) -> str:
        if isinstance(content, dict):
            content = canonical_json(content)
        sha = sha256_hex(content)
        evidence_id = f"EV-{dept}-{sha[:12]}"
        with self.store.tx() as db:
            db.execute("INSERT INTO ms_evidence (evidence_id, dept, mission_id, kind, sha256, content, at)"
                       " VALUES (?,?,?,?,?,?,?) ON CONFLICT(evidence_id) DO NOTHING",
                       (evidence_id, dept, mission_id, kind, sha, content, utc_now()))
        return evidence_id

    def evidence(self, dept: str | None = None) -> list[dict]:
        with self.store.tx() as db:
            if dept:
                return [dict(r) for r in db.execute(
                    "SELECT evidence_id, dept, mission_id, kind, sha256, at FROM ms_evidence"
                    " WHERE dept=? ORDER BY id", (dept,))]
            return [dict(r) for r in db.execute(
                "SELECT evidence_id, dept, mission_id, kind, sha256, at FROM ms_evidence ORDER BY id")]

    # ---------- conflicts ------------------------------------------------------------
    def record_conflict(self, kind: str, subject: str, requester_sec: str, owner: str | None,
                        detail: str) -> int:
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO ms_conflicts (kind, subject, requester, owner, detail, state, at)"
                             " VALUES (?,?,?,?,?, 'open', ?)",
                             (kind, subject, requester_sec, owner, detail, utc_now()))
            cid = int(cur.lastrowid)
            audit_append(db, requester_sec.lower(), "conflict.recorded", subject,
                         {"conflict_id": cid, "kind": kind})
        if self.notifications:
            self.notifications.add("human-required", "high",
                                   f"Cross-department conflict #{cid}", detail[:500])
        self.bus.send(requester_sec, "SEC-00", "escalation",
                      f"conflict #{cid}: {kind}", {"conflict_id": cid, "subject": subject, "detail": detail})
        return cid

    def conflicts(self, open_only: bool = False) -> list[dict]:
        with self.store.tx() as db:
            q = "SELECT * FROM ms_conflicts" + (" WHERE state='open'" if open_only else "") + " ORDER BY id"
            return [dict(r) for r in db.execute(q)]

    # ---------- mission submission ------------------------------------------------------
    def submit_mission(self, principal: str, mission_id: str, title: str, kind: str, payload: dict,
                       project: str = "", agent: str | None = None, priority: str = "normal",
                       idem_key: str | None = None) -> dict:
        """Permission-checked, dedupe-checked, backpressure-checked mission + first job."""
        if kind not in self.handlers:
            raise ValueError(f"unknown job kind {kind}")
        handler_sec = self.handlers[kind][0]
        profile = self.profiles.profile_for(principal)
        if profile is None:
            from .errors import UnknownPrincipal
            raise UnknownPrincipal(f"unknown principal {principal}")
        if profile.sec_id != handler_sec:
            from .errors import ScopeViolation
            raise ScopeViolation(f"job kind {kind} belongs to {handler_sec}, submitter is {profile.sec_id}")
        self.perms.require(principal, "mission.create")
        self.governor.gate()
        mission = self.queues.create_mission(principal, mission_id, title, project=project, agent=agent,
                                             priority=priority, idem_key=idem_key,
                                             estop_active=self.governor.estop_active)
        self.queues.enqueue_job(mission["dept"], mission_id, kind, payload,
                                idem_key=f"{mission_id}:job1", estop_active=self.governor.estop_active)
        self.audit(principal, "mission.submit", mission_id,
                   {"kind": kind, "dept": mission["dept"], "title": title})
        return mission

    # ---------- execution ----------------------------------------------------------------
    def tick(self, limit: int | None = None) -> list[int]:
        """Lease queued jobs (bounded), dispatch to the shared pool, collect results."""
        self.governor.gate()
        dept_limits = {p.dept: p.max_concurrent for p in self.profiles.secretaries.values()}
        workers = self.profiles.runtime["max_workers"]
        leased = self.queues.lease_jobs(dept_limits, limit or workers)
        ids: list[int] = []
        for job in leased:
            ids.append(job["job_id"])
            fut = self.governor.pool().submit(self._run_job, job)
            with self._lock:
                self._futures.append(fut)
        with self._lock:
            done = [f for f in self._futures if f.done()]
            for f in done:
                self._futures.remove(f)
        return ids

    def _run_job(self, job: dict) -> dict:
        dept = job["dept"]
        sec_id = self.profiles.by_dept[dept].sec_id
        self.governor.touch(sec_id)
        try:
            self.governor.gate()
        except KernelStopped as exc:
            self.queues.fail_job(job["job_id"], f"estop: {exc}", mission_state="estopped")
            return {"job_id": job["job_id"], "state": "estopped"}
        kind = job["kind"]
        sec, fn = self.handlers[kind]
        if sec != sec_id:
            self.queues.fail_job(job["job_id"], f"scope violation: {kind} belongs to {sec}, queue {dept}",
                                 mission_state="failed")
            self.record_conflict("scope", job["mission_id"], sec_id, sec,
                                 f"job kind {kind} dispatched to wrong department")
            return {"job_id": job["job_id"], "state": "failed"}
        # budget pre-check: estimated units are declared per handler kind (cheap, deterministic)
        units = {"api.evaluate": (1.5, 0.0), "api.recommend": (0.0, 0.1), "product.acceptance": (0.0, 0.2),
                 "product.register": (0.0, 0.0), "dev.build": (0.0, 0.3), "info.classify": (0.2, 0.0),
                 "report.consolidate": (0.0, 0.1), "conflict.resolve": (0.0, 0.0),
                 "resource.allocate": (0.0, 0.0)}.get(kind, (0.0, 0.0))
        try:
            self.governor.check_budget(dept, model_units=units[0], tool_units=units[1])
        except MultiSecError as exc:
            self.queues.wait_job(job["job_id"], f"budget gate: {exc}")
            self.audit(sec_id.lower(), "job.budget-wait", job["mission_id"], str(exc))
            if self.notifications:
                self.notifications.add("human-required", "warning",
                                       f"Budget exhausted in {sec_id}", str(exc))
            return {"job_id": job["job_id"], "state": "waiting-human"}
        started = time.time()
        try:
            result = fn(self, job)
            self.queues.finish_job(job["job_id"], result)
            self.audit(sec_id.lower(), "job.done", job["mission_id"],
                       {"kind": kind, "duration_s": round(time.time() - started, 4)})
            return {"job_id": job["job_id"], "state": "done", "result": result}
        except ArtifactConflict as exc:
            owner = self.perms.owner_of(self.store, _subject_of(job))
            cid = self.record_conflict("artifact-write", job["mission_id"], sec_id, owner, str(exc))
            self.queues.fail_job(job["job_id"], f"conflict #{cid}: {exc}", mission_state="blocked")
            self.audit(sec_id.lower(), "job.conflict", job["mission_id"], str(exc))
            return {"job_id": job["job_id"], "state": "blocked", "conflict_id": cid}
        except MultiSecError as exc:
            self.queues.fail_job(job["job_id"], str(exc), mission_state="failed")
            self.audit(sec_id.lower(), "job.failed", job["mission_id"], str(exc))
            return {"job_id": job["job_id"], "state": "failed"}
        except Exception as exc:  # unexpected: never crash the pool
            self.queues.fail_job(job["job_id"], f"unexpected {exc.__class__.__name__}: {exc}",
                                 mission_state="failed")
            self.audit(sec_id.lower(), "job.error", job["mission_id"],
                       f"{exc.__class__.__name__}: {exc}")
            return {"job_id": job["job_id"], "state": "failed"}

    def run_until_quiet(self, deadline_s: float = 60.0, poll_s: float = 0.05) -> dict:
        """Drain all queues (demo/tests). Deliver bus messages + idle sweep each loop."""
        t0 = time.time()
        cycles = 0
        while time.time() - t0 < deadline_s:
            cycles += 1
            self.bus.deliver_pending()
            self.tick()
            with self.store.tx() as db:
                row = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE state IN ('queued','running')").fetchone()
            if row["c"] == 0:
                with self._lock:
                    pending = [f for f in self._futures if not f.done()]
                if not pending:
                    break
            time.sleep(poll_s)
        self.bus.deliver_pending()
        self.governor.idle_sweep()
        with self.store.tx() as db:
            left = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE state IN ('queued','running')").fetchone()["c"]
        return {"cycles": cycles, "unfinished": left, "deadline_exceeded": left > 0}

    # ---------- restart recovery -----------------------------------------------------------
    def recover(self) -> dict:
        requeued = self.queues.requeue_inflight()
        estop = self.governor.estop_active()
        with self.store.tx() as db:
            for mid in requeued:
                db.execute("INSERT INTO ms_recovery_events (kind, subject, detail, at)"
                           " VALUES ('mission-requeued', ?, 'recovered after restart', ?)", (mid, utc_now()))
        return {"requeued_missions": requeued, "estop_latched": estop, "at": utc_now()}

    def recovery_events(self) -> list[dict]:
        with self.store.tx() as db:
            return [dict(r) for r in db.execute("SELECT * FROM ms_recovery_events ORDER BY id")]

    # ---------- emergency stop ---------------------------------------------------------------
    def emergency_stop(self, actor: str, reason: str) -> dict:
        self.audit(actor, "estop.raise", "kernel", reason)
        return self.governor.estop(actor, reason)

    def emergency_clear(self, actor: str) -> dict:
        out = self.governor.estop_clear(actor)
        self.audit(actor, "estop.clear", "kernel", "owner cleared")
        return out

    # ---------- misc helpers --------------------------------------------------------------------
    def pick_agent(self) -> str:
        """Agent allocation from the shared registry view (mock channel agents only)."""
        with self.store.tx() as db:
            row = db.execute("SELECT agent_id FROM agents WHERE status IN ('registered','manual-only')"
                             " ORDER BY agent_id LIMIT 1").fetchone()
            return row["agent_id"] if row else "mock-agent"

    def seed_agents(self, agents: list[dict]) -> int:
        from aqsec.registry import Registry
        reg = Registry(self.store, self.perms)
        added = reg.seed(agents)
        self.audit("operator", "ms.agents.seed", "registry", {"added": added})
        return added

    def overview(self) -> dict:
        with self.store.tx() as db:
            def rows(q, args=()):
                return [dict(r) for r in db.execute(q, args)]
            by_dept = self.queues.stats()
            jobs = rows("SELECT job_id, dept, mission_id, kind, state, attempts, error FROM ms_jobs ORDER BY job_id")
            products = rows("SELECT * FROM ms_products ORDER BY product_id")
            evaluations = rows("SELECT eval_id, provider, model, capability, score, verdict, label FROM"
                               " ms_evaluations ORDER BY eval_id")
            reports = rows("SELECT report_id, dept, kind, title, evidence_sha256, at FROM ms_reports ORDER BY at")
            knowledge = self.memory.knowledge_status()
            evidence_count = db.execute("SELECT COUNT(*) c FROM ms_evidence").fetchone()["c"]
        return {
            "version": __version__, "mission_id": MISSION_ID, "scope": SCOPE,
            "baseline": {"version": "0.29.0-rc2.3", "import": "aqsec (byte-identical vendored RC2.3)"},
            "secretaries": self.governor.secretaries_state(),
            "missions": self.queues.list_missions(),
            "mission_stats_by_dept": by_dept,
            "jobs": jobs,
            "conflicts": self.conflicts(),
            "approvals": self.approvals.pending(),
            "messages": self.bus.list(),
            "budgets": self.governor.budgets(),
            "products": products,
            "evaluations": evaluations,
            "knowledge": knowledge,
            "reports": reports,
            "evidence_count": evidence_count,
            "audit_head": self.audit_head(),
            "estop": {"active": self.governor.estop_active()},
            "recovery": self.recovery_report,
            "runtime": self.profiles.runtime,
            "simulated": True,
        }

    def close(self) -> None:
        self.governor.shutdown_pool(wait=True)
        self.store.close()


def _subject_of(job: dict) -> str:
    payload = json.loads(job["payload"]) if isinstance(job["payload"], str) else dict(job["payload"] or {})
    product = payload.get("product")
    if product:
        return f"product:{str(product).lower().replace(' ', '-')}"
    project = payload.get("project")
    if project:
        return f"dev:{str(project).lower().replace(' ', '-')}"
    return job["mission_id"]
