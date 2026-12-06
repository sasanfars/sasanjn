"""Module O: Continuous Operations Engine (durable queue, schedules, unattended work).

- Durable SQLite queue; every job has a unique idempotency key, so the same work
  can never be queued twice and a succeeded job is never run again.
- Atomic leasing (UPDATE ... WHERE status='queued') prevents double execution even
  with several workers.
- Independent missions: each job runs isolated; a failing/blocked agent only delays
  its own jobs (status stays 'queued' with a wait_reason), others continue.
- Retry limits with exponential cooldown; permanent errors fail fast.
- Unknown outcomes: a job that was running when the process died (or raised
  UnknownOutcome) is re-queued only if it is reversible. Irreversible jobs go to
  'unknown' and wait for a human decision - they are never repeated automatically.
- Checkpoints: handlers persist progress with ctx.checkpoint(); retries resume from it.
- Resource guard: leasing pauses when disk space or RSS crosses the configured limits.
- Budget + permission: jobs that name a provider need an authorized provider with
  budget (API pool) and a single-use 'provider.invoke' approval; no provider is ever
  invoked by RC2 except the mock transport.
- Mission pause/resume and the browser emergency stop are honoured before every lease.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .security import audit_append
from .util import utc_now

TERMINAL = {"succeeded", "failed", "cancelled"}
STATUSES = {"queued", "leased", "running", "succeeded", "failed", "cancelled", "unknown", "interrupted"}


class OpsError(Exception):
    pass


class TransientError(Exception):
    """Retry later (network hiccup, rate limit, temporary unavailability)."""


class PermanentError(Exception):
    """Do not retry."""


class UnknownOutcome(Exception):
    """The side effect may or may not have happened."""


class AgentUnavailable(Exception):
    """The agent this job depends on cannot take work now."""


class HumanRequired(Exception):
    """Stop and ask the owner (CAPTCHA, login, ambiguous result)."""


def rss_mb() -> float | None:
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            h = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize / 1048576
            return None
        with open("/proc/self/statm") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576
    except Exception:
        return None


class JobContext:
    def __init__(self, engine: "Ops", job: dict):
        self.engine = engine
        self.job = job
        self.payload = json.loads(job["payload"])
        self.checkpoint_data = json.loads(job["checkpoint"]) if job["checkpoint"] else {}

    def checkpoint(self, data: dict) -> None:
        self.checkpoint_data = dict(data)
        with self.engine.store.tx() as db:
            db.execute("UPDATE ops_jobs SET checkpoint=?, updated_at=? WHERE id=?",
                       (json.dumps(self.checkpoint_data), utc_now(), self.job["id"]))


class Ops:
    def __init__(self, store, cfg: dict, permissions, approvals=None, registry=None, apipool=None,
                 publish=None, state_dir=None, clock=time.time):
        self.store = store
        self.cfg = cfg["ops"]
        self.permissions = permissions
        self.approvals = approvals
        self.registry = registry
        self.apipool = apipool
        self.publish = publish or (lambda *a, **k: None)
        self.state_dir = state_dir
        self.clock = clock
        self.handlers: dict[str, dict] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._futures: dict[int, object] = {}
        self._lock = threading.RLock()
        self.paused_reason: str | None = None
        self.network = {"degraded": False, "consecutive_failures": 0}
        self.estop_check = lambda: False
        self.register("noop", lambda ctx: {"ok": True, "echo": ctx.payload.get("echo")})

    # -- handlers -------------------------------------------------------------------------
    def register(self, kind: str, fn, irreversible: bool = False, needs_approval: str | None = None,
                 network: bool = False) -> None:
        self.handlers[kind] = {"fn": fn, "irreversible": irreversible, "approval": needs_approval, "network": network}

    # -- enqueue ---------------------------------------------------------------------------
    def enqueue(self, kind: str, payload: dict, actor: str, idem_key: str, mission_id: str | None = None,
                agent_id: str | None = None, run_at: float | None = None, max_attempts: int | None = None,
                provider: str | None = None, cost_units: float = 0.0, approval_id: int | None = None,
                irreversible: bool | None = None) -> dict:
        if not self.permissions.allowed(actor, "ops.enqueue"):
            raise OpsError("not permitted: ops.enqueue")
        if kind not in self.handlers:
            raise OpsError(f"unknown job kind {kind}")
        if not idem_key or len(idem_key) > 200:
            raise OpsError("idempotency key required")
        h = self.handlers[kind]
        irrev = h["irreversible"] if irreversible is None else (bool(irreversible) or h["irreversible"])
        now = self.clock()
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM ops_jobs WHERE idem_key=?", (idem_key,)).fetchone()
            if row:
                if row["kind"] != kind or json.loads(row["payload"]) != payload:
                    raise OpsError("idempotency key reused with different work")
                return dict(row) | {"idempotent": True}
            cur = db.execute(
                "INSERT INTO ops_jobs (idem_key, kind, payload, mission_id, agent_id, status, irreversible, max_attempts,"
                " run_epoch, provider, cost_units, approval_id, created_by, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (idem_key, kind, json.dumps(payload, sort_keys=True), mission_id, agent_id, "queued", int(irrev),
                 int(max_attempts or self.cfg["default_max_attempts"]), run_at or now, provider, float(cost_units),
                 approval_id, actor, utc_now(), utc_now()))
            audit_append(db, actor, "ops.enqueue", kind, {"job": cur.lastrowid, "idem_key": idem_key, "mission": mission_id})
        return self.get(cur.lastrowid)

    def get(self, job_id: int) -> dict:
        row = self.store.one("SELECT * FROM ops_jobs WHERE id=?", (job_id,))
        if not row:
            raise OpsError("unknown job")
        return row

    def list(self, status: str | None = None, limit: int = 200) -> list[dict]:
        if status:
            return self.store.query("SELECT * FROM ops_jobs WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
        return self.store.query("SELECT * FROM ops_jobs ORDER BY id DESC LIMIT ?", (limit,))

    # -- mission pause / resume ----------------------------------------------------------------
    def pause_mission(self, mission_id: str, actor: str, reason: str = "", authorized: bool = False) -> dict:
        """Pause = no new jobs/browser actions for this mission. Lifecycle state is not changed
        (the lifecycle stays mirrored to the authority); `authorized` is set by the remote layer
        after its own scope check."""
        if not authorized and not self.permissions.allowed(actor, "mission.pause"):
            raise OpsError("not permitted: mission.pause")
        with self.store.tx() as db:
            db.execute("INSERT INTO mission_controls VALUES (?,?,?,?,?) ON CONFLICT(mission_id) DO UPDATE SET paused=1,"
                       " by_actor=excluded.by_actor, reason=excluded.reason, at=excluded.at",
                       (mission_id, 1, actor, reason[:200], utc_now()))
            audit_append(db, actor, "mission.pause", mission_id, {"reason": reason[:200]})
        self.publish("ops", "info", f"{mission_id}: paused by {actor}", mission_id=mission_id)
        return {"mission_id": mission_id, "paused": True}

    def resume_mission(self, mission_id: str, actor: str, authorized: bool = False) -> dict:
        if not authorized and not self.permissions.allowed(actor, "mission.pause"):
            raise OpsError("not permitted: mission.pause")
        with self.store.tx() as db:
            db.execute("UPDATE mission_controls SET paused=0, by_actor=?, at=? WHERE mission_id=?", (actor, utc_now(), mission_id))
            audit_append(db, actor, "mission.resume", mission_id, {})
        self.publish("ops", "info", f"{mission_id}: resumed by {actor}", mission_id=mission_id)
        return {"mission_id": mission_id, "paused": False}

    def is_paused(self, mission_id: str | None) -> bool:
        if not mission_id:
            return False
        r = self.store.one("SELECT paused FROM mission_controls WHERE mission_id=?", (mission_id,))
        return bool(r and r["paused"])

    # -- agent availability -------------------------------------------------------------------
    def set_agent_available(self, agent_id: str, available: bool, reason: str = "") -> None:
        prev = self.store.one("SELECT available FROM agent_availability WHERE agent_id=?", (agent_id,))
        with self.store.tx() as db:
            db.execute("INSERT INTO agent_availability VALUES (?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET"
                       " available=excluded.available, reason=excluded.reason, since=excluded.since",
                       (agent_id, int(available), reason[:200], utc_now()))
        if prev is None or bool(prev["available"]) != available:
            self.publish("registry", "agent-status", f"{agent_id}: {'available' if available else 'unavailable'}",
                         body=reason, priority="normal" if available else "high")

    def agent_available(self, agent_id: str | None) -> tuple[bool, str]:
        if not agent_id:
            return True, ""
        r = self.store.one("SELECT available, reason FROM agent_availability WHERE agent_id=?", (agent_id,))
        if r and not r["available"]:
            return False, r["reason"] or "agent unavailable"
        if self.registry:
            try:
                st = self.registry.get(agent_id).get("status")
                if st in ("blocked", "offline"):
                    return False, f"registry status {st}"
            except Exception:
                return False, "agent not registered"
        return True, ""

    # -- resources -----------------------------------------------------------------------------
    def resources(self) -> dict:
        disk = shutil.disk_usage(self.state_dir) if self.state_dir else None
        r = {"rss_mb": rss_mb(), "disk_free_mb": disk.free // 1048576 if disk else None,
             "queued": self.store.one("SELECT COUNT(*) n FROM ops_jobs WHERE status='queued'")["n"],
             "running": self.store.one("SELECT COUNT(*) n FROM ops_jobs WHERE status IN ('leased','running')")["n"],
             "unknown": self.store.one("SELECT COUNT(*) n FROM ops_jobs WHERE status='unknown'")["n"],
             "network_degraded": self.network["degraded"], "paused_reason": self.paused_reason}
        return r

    def _resource_block(self) -> str | None:
        r = self.resources()
        if r["disk_free_mb"] is not None and r["disk_free_mb"] < float(self.cfg["min_disk_free_mb"]):
            return f"disk free {r['disk_free_mb']} MB below limit"
        if r["rss_mb"] is not None and r["rss_mb"] > float(self.cfg["max_rss_mb"]):
            return f"memory {r['rss_mb']:.0f} MB above limit"
        return None

    # -- scheduling ------------------------------------------------------------------------------
    def add_schedule(self, name: str, kind: str, payload: dict, actor: str, interval_seconds: int | None = None,
                     daily_at: str | None = None) -> dict:
        if not self.permissions.allowed(actor, "ops.control"):
            raise OpsError("not permitted: ops.control")
        if kind not in self.handlers or self.handlers[kind]["irreversible"]:
            raise OpsError("schedules may only run known, reversible job kinds")
        if bool(interval_seconds) == bool(daily_at):
            raise OpsError("give exactly one of interval_seconds or daily_at")
        if interval_seconds is not None and int(interval_seconds) < 10:
            raise OpsError("interval too short")
        nxt = self._next_slot(interval_seconds, daily_at, self.clock())
        with self.store.tx() as db:
            db.execute("INSERT INTO ops_schedules (name, kind, payload, interval_seconds, daily_at, next_epoch, created_at)"
                       " VALUES (?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, payload=excluded.payload,"
                       " interval_seconds=excluded.interval_seconds, daily_at=excluded.daily_at, next_epoch=excluded.next_epoch",
                       (name, kind, json.dumps(payload, sort_keys=True), interval_seconds, daily_at, nxt, utc_now()))
            audit_append(db, actor, "ops.schedule", name, {"kind": kind, "interval": interval_seconds, "daily_at": daily_at})
        return self.store.one("SELECT * FROM ops_schedules WHERE name=?", (name,))

    @staticmethod
    def _next_slot(interval, daily_at, now: float) -> float:
        if interval:
            return now + int(interval)
        h, m = (int(x) for x in daily_at.split(":"))
        d = datetime.fromtimestamp(now, timezone.utc).replace(hour=h, minute=m, second=0, microsecond=0)
        if d.timestamp() <= now:
            d += timedelta(days=1)
        return d.timestamp()

    def schedule_tick(self, now: float | None = None) -> list[int]:
        now = self.clock() if now is None else now
        made = []
        for s in self.store.query("SELECT * FROM ops_schedules WHERE enabled=1 AND next_epoch<=?", (now,)):
            slot = str(int(s["next_epoch"]))
            job = self.enqueue(s["kind"], json.loads(s["payload"]), "system", f"sched:{s['name']}:{slot}")
            made.append(job["id"])
            with self.store.tx() as db:
                db.execute("UPDATE ops_schedules SET next_epoch=?, last_slot=? WHERE name=?",
                           (self._next_slot(s["interval_seconds"], s["daily_at"], max(now, s["next_epoch"])), slot, s["name"]))
        return made

    # -- execution ----------------------------------------------------------------------------------
    def _lease_candidates(self, now: float, limit: int) -> list[dict]:
        if self.estop_check():
            self.paused_reason = "emergency stop active"
            return []
        block = self._resource_block()
        self.paused_reason = block
        if block:
            return []
        running = self.store.query("SELECT agent_id, COUNT(*) n FROM ops_jobs WHERE status IN ('leased','running') GROUP BY agent_id")
        per_agent = {r["agent_id"]: r["n"] for r in running}
        total = sum(per_agent.values())
        out = []
        for job in self.store.query("SELECT * FROM ops_jobs WHERE status='queued' AND run_epoch<=? ORDER BY run_epoch, id LIMIT 200",
                                    (now,)):
            if total + len(out) >= int(self.cfg["max_concurrent"]) or len(out) >= limit:
                break
            reason = None
            if self.is_paused(job["mission_id"]):
                reason = "mission paused"
            else:
                ok, why = self.agent_available(job["agent_id"])
                if not ok:
                    reason = why
                elif job["agent_id"] and per_agent.get(job["agent_id"], 0) >= int(self.cfg["max_per_agent"]):
                    reason = "agent busy"
            if reason:
                if job["wait_reason"] != reason:
                    with self.store.tx() as db:
                        db.execute("UPDATE ops_jobs SET wait_reason=? WHERE id=?", (reason, job["id"]))
                continue
            with self.store.tx() as db:
                cur = db.execute("UPDATE ops_jobs SET status='leased', lease_epoch=?, wait_reason=NULL, updated_at=?"
                                 " WHERE id=? AND status='queued'", (now + float(self.cfg["lease_seconds"]), utc_now(), job["id"]))
            if cur.rowcount == 1:
                if job["agent_id"]:
                    per_agent[job["agent_id"]] = per_agent.get(job["agent_id"], 0) + 1
                out.append(self.get(job["id"]))
        return out

    def run_once(self, now: float | None = None, limit: int = 50) -> list[dict]:
        """Synchronously run every due job that may run now (deterministic; used by tests and ticks)."""
        now = self.clock() if now is None else now
        self.schedule_tick(now)
        return [self._execute(j) for j in self._lease_candidates(now, limit)]

    def _execute(self, job: dict) -> dict:
        h = self.handlers.get(job["kind"])
        attempt = job["attempts"] + 1
        with self.store.tx() as db:
            db.execute("UPDATE ops_jobs SET status='running', attempts=?, updated_at=? WHERE id=?", (attempt, utc_now(), job["id"]))
            run_id = db.execute("INSERT INTO ops_runs (job_id, attempt, outcome, started_at) VALUES (?,?,?,?)",
                                (job["id"], attempt, "running", utc_now())).lastrowid
        outcome, detail, result = "succeeded", "", None
        try:
            if h is None:
                raise PermanentError("handler not registered")
            self._gate(job, h)
            result = h["fn"](JobContext(self, job))
            if h["network"]:
                self._network_ok()
        except TransientError as exc:
            outcome, detail = "transient", str(exc)
            if h and h["network"]:
                self._network_fail()
        except (ConnectionError, TimeoutError) as exc:
            outcome, detail = "transient", exc.__class__.__name__
            self._network_fail()
        except AgentUnavailable as exc:
            outcome, detail = "agent-unavailable", str(exc)
            if job["agent_id"]:
                self.set_agent_available(job["agent_id"], False, str(exc))
        except UnknownOutcome as exc:
            outcome, detail = "unknown", str(exc)
        except HumanRequired as exc:
            outcome, detail = "human", str(exc)
        except PermanentError as exc:
            outcome, detail = "failed", str(exc)
        except Exception as exc:  # unexpected => treat as unknown if irreversible, else transient
            outcome, detail = ("unknown" if job["irreversible"] else "transient"), f"{exc.__class__.__name__}: {exc}"[:300]
        return self._finish(job, attempt, run_id, outcome, detail, result)

    def _gate(self, job: dict, h: dict) -> None:
        if job["provider"]:
            if not self.apipool:
                raise PermanentError("API pool not configured")
            from .apipool import BudgetExceeded, PoolError
            try:
                self.apipool.check_allowed(job["provider"], float(job["cost_units"]))
            except BudgetExceeded as exc:
                raise HumanRequired(str(exc)) from None  # waits for budget reset / owner decision
            except PoolError as exc:
                if "circuit open" in str(exc):
                    raise TransientError(str(exc)) from None
                raise PermanentError(str(exc)) from None  # unauthorized / unknown / data class
        need = h["approval"] or ("provider.invoke" if job["provider"] else None)
        if need:
            if not self.approvals or not job["approval_id"]:
                raise HumanRequired(f"approval '{need}' required")
            if self.store.one("SELECT 1 x FROM ops_runs WHERE job_id=? AND outcome='approval-consumed'", (job["id"],)) is None:
                self.approvals.consume(int(job["approval_id"]), need)  # single use; raises if invalid
                with self.store.tx() as db:
                    db.execute("INSERT INTO ops_runs (job_id, attempt, outcome, started_at) VALUES (?,?,?,?)",
                               (job["id"], 0, "approval-consumed", utc_now()))

    def _finish(self, job, attempt, run_id, outcome, detail, result) -> dict:
        now = self.clock()
        fields = {"updated_at": utc_now(), "lease_epoch": None, "last_error": detail[:500] or None}
        notify = None
        if outcome == "succeeded":
            fields.update(status="succeeded", result=json.dumps(result, default=str)[:20000])
        elif outcome in ("transient", "agent-unavailable"):
            if attempt >= job["max_attempts"]:
                fields["status"] = "failed"
                notify = ("error", f"job {job['id']} ({job['kind']}) failed after {attempt} attempts")
            else:
                cool = min(float(self.cfg["cooldown_max_seconds"]), float(self.cfg["cooldown_base_seconds"]) * 2 ** (attempt - 1))
                fields.update(status="queued", run_epoch=now + cool)
        elif outcome == "unknown":
            if job["irreversible"]:
                fields["status"] = "unknown"
                notify = ("human-required", f"job {job['id']} ({job['kind']}): outcome unknown - not repeated automatically")
            elif attempt < job["max_attempts"]:
                fields.update(status="queued", run_epoch=now + float(self.cfg["cooldown_base_seconds"]))
            else:
                fields["status"] = "failed"
        elif outcome == "human":
            fields["status"] = "unknown" if job["irreversible"] else "queued"
            fields["wait_reason"] = "human required: " + detail[:150]
            fields["run_epoch"] = now + float(self.cfg["cooldown_max_seconds"])
            notify = ("human-required", f"job {job['id']} ({job['kind']}) needs the owner: {detail[:120]}")
        else:
            fields["status"] = "failed"
            notify = ("error", f"job {job['id']} ({job['kind']}) failed: {detail[:120]}")
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.store.tx() as db:
            db.execute(f"UPDATE ops_jobs SET {cols} WHERE id=?", (*fields.values(), job["id"]))
            db.execute("UPDATE ops_runs SET outcome=?, detail=?, ended_at=? WHERE id=?", (outcome, detail[:500], utc_now(), run_id))
            if fields["status"] in ("succeeded", "failed", "unknown"):
                audit_append(db, "system", "ops." + fields["status"], job["kind"], {"job": job["id"], "attempt": attempt})
        if notify:
            self.publish("ops", notify[0], notify[1], mission_id=job["mission_id"])
        return self.get(job["id"])

    def _network_fail(self):
        self.network["consecutive_failures"] += 1
        if self.network["consecutive_failures"] >= 3 and not self.network["degraded"]:
            self.network["degraded"] = True
            self.publish("ops", "disconnect", "network degraded: network jobs are backing off")

    def _network_ok(self):
        if self.network["degraded"]:
            self.publish("ops", "info", "network recovered")
        self.network.update(degraded=False, consecutive_failures=0)

    # -- human resolution of unknown outcomes ------------------------------------------------------
    def resolve_unknown(self, job_id: int, outcome: str, actor: str, note: str = "") -> dict:
        if not self.permissions.allowed(actor, "ops.control"):
            raise OpsError("not permitted")
        job = self.get(job_id)
        if job["status"] != "unknown":
            raise OpsError("job is not in unknown state")
        if outcome not in ("succeeded", "failed", "retry"):
            raise OpsError("outcome must be succeeded, failed or retry")
        status = {"succeeded": "succeeded", "failed": "failed", "retry": "queued"}[outcome]
        with self.store.tx() as db:
            db.execute("UPDATE ops_jobs SET status=?, run_epoch=?, wait_reason=NULL, last_error=?, updated_at=? WHERE id=?",
                       (status, self.clock(), f"resolved by {actor}: {note}"[:300], utc_now(), job_id))
            audit_append(db, actor, "ops.resolve-unknown", str(job_id), {"outcome": outcome, "note": note[:200]})
        return self.get(job_id)

    def cancel(self, job_id: int, actor: str) -> dict:
        if not self.permissions.allowed(actor, "ops.control"):
            raise OpsError("not permitted")
        with self.store.tx() as db:
            cur = db.execute("UPDATE ops_jobs SET status='cancelled', updated_at=? WHERE id=? AND status IN ('queued','unknown')",
                             (utc_now(), job_id))
            if cur.rowcount != 1:
                raise OpsError("only queued/unknown jobs can be cancelled")
            audit_append(db, actor, "ops.cancel", str(job_id), {})
        return self.get(job_id)

    # -- restart recovery -----------------------------------------------------------------------------
    def recover_interrupted(self) -> dict:
        """Called at start-up: jobs that were leased/running when the process died."""
        out = {"requeued": [], "unknown": []}
        for job in self.store.query("SELECT * FROM ops_jobs WHERE status IN ('leased','running','interrupted')"):
            if job["status"] == "leased" or not job["irreversible"]:
                # 'leased' never started its side effect; reversible work can safely run again
                with self.store.tx() as db:
                    db.execute("UPDATE ops_jobs SET status='queued', lease_epoch=NULL, updated_at=? WHERE id=?", (utc_now(), job["id"]))
                    db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                               ("restart", "ops-job", str(job["id"]), "requeue", "ok", utc_now()))
                out["requeued"].append(job["id"])
            else:
                with self.store.tx() as db:
                    db.execute("UPDATE ops_jobs SET status='unknown', wait_reason=?, updated_at=? WHERE id=?",
                               ("interrupted while running; irreversible", utc_now(), job["id"]))
                    db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                               ("restart", "ops-job", str(job["id"]), "hold-unknown", "human-required", utc_now()))
                out["unknown"].append(job["id"])
                self.publish("recovery", "human-required",
                             f"job {job['id']} ({job['kind']}) was interrupted; outcome unknown - owner decision needed",
                             mission_id=job["mission_id"])
        return out

    # -- background loop + safe shutdown ----------------------------------------------------------------
    def start(self) -> None:
        if self._thread or not self.cfg.get("enabled", True):
            return
        self._stop.clear()
        self._pool = ThreadPoolExecutor(max_workers=max(1, int(self.cfg["max_concurrent"])), thread_name_prefix="aq-ops")
        self._thread = threading.Thread(target=self._loop, daemon=True, name="aq-ops-loop")
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(float(self.cfg["tick_seconds"])):
            try:
                self.schedule_tick()
                with self._lock:
                    self._futures = {k: f for k, f in self._futures.items() if not f.done()}
                    for job in self._lease_candidates(self.clock(), int(self.cfg["max_concurrent"])):
                        self._futures[job["id"]] = self._pool.submit(self._execute, job)
            except Exception as exc:
                print(f"[ops] {exc.__class__.__name__}", flush=True)

    def stop(self, grace: float = 10.0) -> dict:
        """Safe shutdown: stop leasing, let running jobs finish within the grace period."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=grace)
        deadline = time.time() + grace
        for f in list(self._futures.values()):
            try:
                f.result(timeout=max(0.1, deadline - time.time()))
            except Exception:
                pass
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)
        self._thread, self._pool = None, None
        still = self.store.query("SELECT id FROM ops_jobs WHERE status IN ('leased','running')")
        with self.store.tx() as db:
            for r in still:
                db.execute("UPDATE ops_jobs SET status='interrupted', updated_at=? WHERE id=?", (utc_now(), r["id"]))
        return {"interrupted": [r["id"] for r in still]}
