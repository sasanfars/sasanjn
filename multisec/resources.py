"""Resource governor: bounded concurrency, budgets, backpressure, on-demand activation.

Lightweight CPU-first design (mirrors RC2.3 ops semantics):
- ONE shared bounded worker pool for all departments (never 5 heavy runtimes);
- per-department concurrency caps from the profile set;
- per-department model/tool unit budgets; exhaustion parks jobs as
  waiting-human instead of silently retrying (safe handling of usage limits);
- on-demand activation: departments become active on first work and idle out
  after `idle_deactivate_seconds`;
- emergency stop: a latched global gate that refuses every write/submit.
"""

from __future__ import annotations

import concurrent.futures
import threading

from .errors import BudgetExceeded, KernelStopped
from .util_ext import utc_now


class Governor:
    def __init__(self, store, profiles):
        self.store = store
        self.profiles = profiles
        self.rt = profiles.runtime
        self._pool: concurrent.futures.ThreadPoolExecutor | None = None
        self._pool_lock = threading.Lock()
        self._stopped = threading.Event()
        self._estop_lock = threading.Lock()

    # -- shared pool lifecycle ----------------------------------------------------
    def pool(self) -> concurrent.futures.ThreadPoolExecutor:
        with self._pool_lock:
            if self._pool is None:
                self._pool = concurrent.futures.ThreadPoolExecutor(
                    max_workers=self.rt["max_workers"], thread_name_prefix="ms-worker")
            return self._pool

    def shutdown_pool(self, wait: bool = True) -> None:
        with self._pool_lock:
            pool, self._pool = self._pool, None
        if pool is not None:
            pool.shutdown(wait=wait)

    # -- emergency stop (latched; owner-only clear) --------------------------------
    def estop_active(self) -> bool:
        with self.store.tx() as db:
            row = db.execute("SELECT active FROM ms_estop WHERE id=1").fetchone()
            return bool(row and row["active"])

    def estop(self, by_actor: str, reason: str) -> dict:
        with self.store.tx() as db:
            now = utc_now()
            db.execute("INSERT INTO ms_estop (id, active, by_actor, reason, at) VALUES (1, 1, ?, ?, ?)"
                       " ON CONFLICT(id) DO UPDATE SET active=1, by_actor=excluded.by_actor,"
                       " reason=excluded.reason, at=excluded.at", (by_actor, reason, now))
            # park every running job with its checkpoint preserved; queued stays queued but gated
            db.execute("UPDATE ms_jobs SET state='estopped', updated_at=? WHERE state='running'", (now,))
            db.execute("UPDATE ms_missions SET state='estopped', updated_at=? WHERE state IN ('running','queued')",
                       (now,))
            db.execute("INSERT INTO ms_resource_log (phase, detail, at) VALUES ('estop', ?, ?)",
                       (f"raised by {by_actor}: {reason}", now))
        return {"active": True, "by": by_actor, "at": now}

    def estop_clear(self, by_actor: str) -> dict:
        if by_actor != "operator":
            raise KernelStopped("only the operator may clear an emergency stop")
        with self.store.tx() as db:
            now = utc_now()
            db.execute("UPDATE ms_estop SET active=0, by_actor=?, reason=NULL, at=? WHERE id=1", (by_actor, now))
            # resume: estopped jobs re-queue (idempotent handlers, checkpoints preserved)
            db.execute("UPDATE ms_jobs SET state='queued', updated_at=? WHERE state='estopped'", (now,))
            db.execute("UPDATE ms_missions SET state='queued', updated_at=? WHERE state='estopped'", (now,))
            db.execute("INSERT INTO ms_resource_log (phase, detail, at) VALUES ('estop-clear', ?, ?)",
                       (f"cleared by {by_actor}", now))
        return {"active": False, "at": now}

    def gate(self) -> None:
        if self.estop_active():
            raise KernelStopped("emergency stop is latched; refusing operation until the owner clears it")

    # -- budgets --------------------------------------------------------------------
    def seed_budgets(self) -> None:
        with self.store.tx() as db:
            now = utc_now()
            for p in self.profiles.secretaries.values():
                db.execute("INSERT INTO ms_budgets (dept, model_units_max, tool_units_max, updated_at)"
                           " VALUES (?,?,?,?) ON CONFLICT(dept) DO NOTHING",
                           (p.dept, float(p.budget.get("model_units", 50.0)),
                            float(p.budget.get("tool_units", 50.0)), now))

    def check_budget(self, dept: str, model_units: float = 0.0, tool_units: float = 0.0) -> None:
        with self.store.tx() as db:
            row = db.execute("SELECT model_units_max, model_used, tool_units_max, tool_used FROM ms_budgets"
                             " WHERE dept=?", (dept,)).fetchone()
            if row is None:
                raise BudgetExceeded(f"no budget row for {dept}")
            if row["model_used"] + model_units > row["model_units_max"]:
                raise BudgetExceeded(f"model budget exceeded for {dept}: "
                                     f"{row['model_used']}+{model_units} > {row['model_units_max']}")
            if row["tool_used"] + tool_units > row["tool_units_max"]:
                raise BudgetExceeded(f"tool budget exceeded for {dept}: "
                                     f"{row['tool_used']}+{tool_units} > {row['tool_units_max']}")

    def consume(self, dept: str, model_units: float = 0.0, tool_units: float = 0.0) -> None:
        with self.store.tx() as db:
            now = utc_now()
            db.execute("UPDATE ms_budgets SET model_used = model_used + ?, tool_used = tool_used + ?,"
                       " updated_at=? WHERE dept=?", (model_units, tool_units, now, dept))

    def budgets(self) -> list[dict]:
        with self.store.tx() as db:
            return [dict(r) for r in db.execute("SELECT * FROM ms_budgets ORDER BY dept")]

    # -- on-demand activation / idle sweep -------------------------------------------
    def seed_secretaries(self) -> None:
        with self.store.tx() as db:
            now = utc_now()
            for p in self.profiles.secretaries.values():
                db.execute("INSERT INTO ms_secretaries (sec_id, dept, principal, title, state, simulated,"
                           " updated_at) VALUES (?,?,?,?, 'inactive', ?, ?) ON CONFLICT(sec_id) DO NOTHING",
                           (p.sec_id, p.dept, p.principal, p.title, 1 if p.simulated else 0, now))

    def touch(self, sec_id: str) -> None:
        import time
        with self.store.tx() as db:
            db.execute("UPDATE ms_secretaries SET state='active', last_active=?, updated_at=? WHERE sec_id=?",
                       (time.time(), utc_now(), sec_id))

    def idle_sweep(self) -> list[str]:
        import time
        idle_after = self.rt["idle_deactivate_seconds"]
        if idle_after <= 0:
            return []
        now = time.time()
        deactivated: list[str] = []
        with self.store.tx() as db:
            for row in db.execute("SELECT sec_id, last_active FROM ms_secretaries WHERE state='active'").fetchall():
                last = row["last_active"] or 0.0
                busy = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE state='running' AND dept IN"
                                  " (SELECT dept FROM ms_secretaries WHERE sec_id=?)", (row["sec_id"],)).fetchone()["c"]
                if not busy and now - last > idle_after:
                    db.execute("UPDATE ms_secretaries SET state='idle', updated_at=? WHERE sec_id=?",
                               (utc_now(), row["sec_id"]))
                    deactivated.append(row["sec_id"])
        return deactivated

    def secretaries_state(self) -> list[dict]:
        with self.store.tx() as db:
            return [dict(r) for r in db.execute("SELECT * FROM ms_secretaries ORDER BY sec_id")]
