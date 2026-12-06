"""RC2.3 performance changes: their safety invariants (not their speed).

A connection reuse (Store), B group commit of replay outcomes, C bounded start-up replay with background
continuation and readiness, D memory replay outside the global API lock, E memory_outbox(state,id) index.
Invariants checked: done = N, pending = 0, effects = N (no lost / duplicate effect), integrity ok, the API lock
stays available, emergency stop and shutdown are honoured during recovery, crash windows re-apply idempotently.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from helpers import AM_DIR, SRC, SecTestCase, need


class CountingAM:
    """Agent-Memory stand-in with V1.4-style idempotency (save_memory returns ALREADY_EXISTS for a known title)."""

    def __init__(self, delay: float = 0.0):
        self.rows, self.calls, self.delay, self.lock = {}, 0, delay, threading.Lock()

    def save_memory(self, category, title, content, source):
        if self.delay:
            time.sleep(self.delay)
        with self.lock:
            self.calls += 1
            if title in self.rows:
                return {"status": "ALREADY_EXISTS"}
            self.rows[title] = content
            return {"status": "OK"}

    def get_mission(self, mission_id):  # unused here; keeps the adapter's optional calls harmless
        return {"status": "NOT_FOUND"}


def _queue(sec, n, prefix="bench"):
    args = [(json.dumps({"category": "CLAIM", "title": f"{prefix}-{i:05d}", "content": "synthetic",
                         "source": "local-only"}),) for i in range(n)]
    with sec.store.tx() as db:
        db.executemany("INSERT INTO memory_outbox (op, args, state, at) VALUES ('save_memory', ?, 'pending', 'x')", args)


def _counts(sec):
    return {r["state"]: r["n"] for r in sec.store.query("SELECT state, COUNT(*) n FROM memory_outbox"
                                                         " WHERE op='save_memory' GROUP BY state")}


class _AMPatched(SecTestCase):
    """Every Secretary built by make() gets the CountingAM injected before start-up replay runs."""

    budget = 2.0
    delay = 0.0

    def setUp(self):
        self.am = CountingAM(self.delay)
        super().setUp()

    def make(self, extra=None):
        am = getattr(self, "am", None)
        extra = dict(extra or {})
        extra.setdefault("memory", {"startup_replay_budget_seconds": self.budget})
        if am is None:
            return super().make(extra)

        def fake_load(mem_self):
            mem_self.mod, mem_self.error = am, None
        with mock.patch("aqsec.memory.AgentMemory._load", fake_load):
            return super().make(extra)


class BoundedStartup(_AMPatched):
    budget = 0.0
    delay = 0.002

    def _restart_with_backlog(self, n=300):
        _queue(self.sec, n)
        self.sec.shutdown()
        self.sec = self.make()

    def test_backlog_continues_in_background_and_completes_exactly_once(self):
        self._restart_with_backlog()
        self.assertEqual(self.sec.recovery_report["memory_outbox"]["deferred_budget"], 300)
        self.assertEqual(self.sec.readiness["state"], "recovering")
        self.assertTrue(self.sec.wait_ready(60))
        self.assertEqual(_counts(self.sec), {"done": 300})
        self.assertEqual((len(self.am.rows), self.am.calls), (300, 300))
        self.assertEqual(self.sec.readiness["memory_replay"]["state"], "complete")
        ev = self.sec.store.query("SELECT outcome FROM recovery_events WHERE kind='memory-outbox-background-replay'")
        self.assertEqual(ev, [{"outcome": "complete"}])

    def test_recovery_dependent_api_is_503_and_others_answer_while_recovering(self):
        from aqsec.server import ApiError, route
        self._restart_with_backlog(2000)
        self.assertEqual(self.sec.readiness["state"], "recovering")
        with self.assertRaises(ApiError) as cm:
            route(self.sec, "GET", "/api/missions/divergence", {}, {})
        self.assertEqual(cm.exception.status, 503)
        t0 = time.monotonic()
        with self.sec.lock:  # what every HTTP request takes
            route(self.sec, "GET", "/api/state", {}, {})
            route(self.sec, "POST", "/api/missions", {}, {"mission_id": "AQ-M28-RC23-C", "title": "during recovery"})
            h = route(self.sec, "GET", "/api/health", {}, {})
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(h["readiness"]["state"], "recovering")
        self.sec.wait_ready(120)
        self.assertIsInstance(route(self.sec, "GET", "/api/missions/divergence", {}, {}), list)  # available again

    def test_shutdown_during_recovery_then_restart_finishes_without_duplicates(self):
        self._restart_with_backlog(2000)
        time.sleep(0.2)
        t0 = time.monotonic()
        self.sec.shutdown()
        self.assertLess(time.monotonic() - t0, 10)
        mid = _counts(self.sec)
        self.assertGreater(mid.get("pending", 0), 0, "stopped between rows")
        self.assertEqual(mid.get("done", 0) + mid.get("pending", 0), 2000)
        self.sec = self.make()
        self.assertTrue(self.sec.wait_ready(120))
        self.assertEqual(_counts(self.sec), {"done": 2000})
        self.assertEqual(len(self.am.rows), 2000)
        self.assertLessEqual(self.am.calls - 2000, 32, "only the unrecorded group-commit window is re-applied")

    def test_emergency_stop_pauses_recovery_and_tick_drains_after_clear(self):
        self._restart_with_backlog(2000)
        with self.sec.lock:
            self.sec.browserctl.estop("operator", "test emergency stop during recovery")
        self.sec._replay_thread.join(30)
        self.assertEqual(self.sec.readiness["memory_replay"]["state"], "paused")
        self.assertEqual(self.sec.readiness["state"], "recovering")
        paused = _counts(self.sec).get("pending", 0)
        self.assertGreater(paused, 0)
        self.assertNotIn("memory_outbox", self.sec.tick(), "no replay while the emergency stop is active")
        self.assertEqual(_counts(self.sec).get("pending", 0), paused)
        with self.sec.lock:
            self.sec.browserctl.clear_estop("operator")
        for _ in range(20):
            self.sec.tick()
            if self.sec.readiness["state"] == "ready":
                break
        self.assertEqual(self.sec.readiness["state"], "ready")
        self.assertEqual(_counts(self.sec), {"done": 2000})
        self.assertEqual(len(self.am.rows), 2000)

    def test_unbounded_budget_keeps_rc22_blocking_behaviour(self):
        _queue(self.sec, 50)
        self.sec.shutdown()
        self.sec = self.make({"memory": {"startup_replay_budget_seconds": None}})
        self.assertEqual(self.sec.readiness["state"], "ready")
        self.assertEqual(_counts(self.sec), {"done": 50})


class Review2Sequences(_AMPatched):
    """Review 2 (adversarial) sequences around bounded recovery."""
    budget = 0.0
    delay = 0.002

    def test_estop_active_at_startup_keeps_rows_pending_until_cleared(self):
        _queue(self.sec, 200)
        with self.sec.lock:
            self.sec.browserctl.estop("operator", "estop before restart")
        self.sec.shutdown()
        self.sec = self.make()
        self.sec._replay_thread.join(30)
        self.assertEqual(self.sec.readiness["state"], "recovering")
        self.assertEqual(self.sec.readiness["memory_replay"]["state"], "paused")
        self.assertEqual(_counts(self.sec), {"pending": 200})
        self.assertEqual(self.am.calls, 0, "nothing replayed while the emergency stop is active")
        with self.sec.lock:
            self.sec.browserctl.clear_estop("operator")
        for _ in range(5):
            self.sec.tick()
        self.assertEqual(self.sec.readiness["state"], "ready")
        self.assertEqual((_counts(self.sec), len(self.am.rows), self.am.calls), ({"done": 200}, 200, 200))

    def test_tick_during_background_replay_is_single_flight(self):
        _queue(self.sec, 1500)
        self.sec.shutdown()
        self.sec = self.make()
        results = []
        while self.sec._replay_thread.is_alive():
            results.append(self.sec.tick().get("memory_outbox", {}))
        self.sec.wait_ready(60)
        self.assertTrue(any(r.get("busy") for r in results), "tick must not run a second concurrent replay")
        self.assertEqual((_counts(self.sec), len(self.am.rows)), ({"done": 1500}, 1500))
        self.assertEqual(self.am.calls, 1500, "no row applied twice")

    def test_agent_memory_unavailable_at_startup(self):
        _queue(self.sec, 10)
        self.sec.shutdown()
        am, self.am = self.am, None
        try:
            self.sec = self.make({"components": {"agent_memory_dir": ""}})
        finally:
            self.am = am
        self.assertEqual(self.sec.readiness["state"], "ready")
        self.assertEqual(self.sec.readiness["memory_replay"], {"state": "agent-memory-unavailable", "pending": 10})

    def test_double_shutdown_and_restart(self):
        _queue(self.sec, 300)
        self.sec.shutdown()
        self.sec = self.make()
        self.sec.shutdown()
        self.sec.shutdown()
        self.sec = self.make()
        self.assertTrue(self.sec.wait_ready(60))
        self.assertEqual((_counts(self.sec), len(self.am.rows)), ({"done": 300}, 300))


class GroupCommit(_AMPatched):
    def test_db_failure_while_recording_a_batch_reapplies_idempotently(self):
        _queue(self.sec, 100)
        real = self.sec.memory._record_batch
        calls = {"n": 0}

        def flaky(batch):
            calls["n"] += 1
            if calls["n"] == 2:
                raise sqlite3.OperationalError("disk I/O error")
            return real(batch)
        with mock.patch.object(self.sec.memory, "_record_batch", side_effect=flaky):
            r1 = self.sec.memory.replay_outbox(group_commit=32)
        self.assertEqual(r1["replayed"], 32)
        self.assertEqual(_counts(self.sec), {"done": 32, "pending": 68})
        r2 = self.sec.memory.replay_outbox(group_commit=32)
        self.assertEqual(r2["replayed"], 68)
        self.assertEqual(_counts(self.sec), {"done": 100})
        self.assertEqual(len(self.am.rows), 100, "no duplicate effect")
        self.assertEqual(self.am.calls, 132, "the unrecorded window of 32 was re-applied through idempotency")

    def test_transient_failure_flushes_successes_first(self):
        _queue(self.sec, 10)
        orig = self.am.save_memory

        def fail_on_6(category, title, content, source):
            if title.endswith("00006"):
                raise sqlite3.OperationalError("database is locked")
            return orig(category, title, content, source)
        self.am.save_memory = fail_on_6
        r = self.sec.memory.replay_outbox(group_commit=32)
        self.assertEqual((r["replayed"], r["retry"]), (6, 1))
        self.assertEqual(_counts(self.sec), {"done": 6, "pending": 4})
        retry = self.sec.store.query("SELECT attempts FROM memory_outbox_retry")
        self.assertEqual(retry, [{"attempts": 1}])

    def test_config_bounds(self):
        self.sec.shutdown()
        self.sec = self.make({"memory": {"startup_replay_budget_seconds": -5, "group_commit_rows": 100000}})
        self.assertEqual((self.sec._replay_budget, self.sec._group_commit), (0.0, 500))
        self.sec.shutdown()
        self.sec = self.make({"memory": {"startup_replay_budget_seconds": 1, "group_commit_rows": 0}})
        self.assertEqual(self.sec._group_commit, 1)

    def test_rc22_mode_group_commit_1(self):
        _queue(self.sec, 20)
        before = self.sec.store.stats["transactions"]
        self.sec.memory.replay_outbox(group_commit=1)
        self.assertEqual(self.sec.store.stats["transactions"] - before, 20)


@need(AM_DIR)
class GroupCommitCrashRealAgentMemory(SecTestCase):
    def test_kill_after_effects_before_batch_commit(self):
        am = self.tmp / "AM"
        shutil.copytree(AM_DIR, am)
        self.sec.shutdown()
        cfg = self.tmp / "crash.json"
        cfg.write_text(json.dumps({"state_dir": str(self.tmp / "crash-state"), "components": {"agent_memory_dir": str(am)},
                                   "memory": {"startup_replay_budget_seconds": None}}))
        code = """
import os, sys, json
from aqsec.app import Secretary
from aqsec.config import load
cfg = load(sys.argv[1]); cfg["components"]["agent_memory_dir"] = ""
s = Secretary(cfg)  # no Agent-Memory: queue 40 rows
with s.store.tx() as db:
    db.executemany("INSERT INTO memory_outbox (op,args,state,at) VALUES ('save_memory',?,'pending','x')",
                   [(json.dumps({"category":"CLAIM","title":f"crash-{i:03d}","content":"c","source":"local-only"}),) for i in range(40)])
s.memory.dir = __import__("pathlib").Path(sys.argv[2]); s.memory._load()
s.memory._record_batch = lambda batch: os._exit(74)   # all 32 effects applied, outcome never recorded
s.memory.replay_outbox(group_commit=32)
"""
        p = subprocess.run([sys.executable, "-B", "-c", code, str(cfg), str(am)], cwd=SRC, capture_output=True,
                           timeout=120)
        self.assertEqual(p.returncode, 74, p.stderr[-800:])
        from aqsec.app import Secretary
        from aqsec.config import load
        s = Secretary(load(cfg, root=SRC))
        try:
            self.assertEqual(_counts(s), {"done": 40})
            with sqlite3.connect(am / "aq_agent_memory.sqlite3") as db:
                n = db.execute("SELECT COUNT(*) FROM memory WHERE title LIKE 'crash-%'").fetchone()[0]
                ok = db.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual((n, ok, s.store.integrity()), (40, "ok", "ok"))
        finally:
            s.shutdown()


class GroupCommitConflicts(_AMPatched):
    def test_conflict_rows_in_a_batch_are_recorded_as_conflict(self):
        _queue(self.sec, 40)
        orig = self.am.save_memory

        def some_conflict(category, title, content, source):
            if title.endswith("7"):
                return {"status": "CONFLICT"}
            return orig(category, title, content, source)
        self.am.save_memory = some_conflict
        r = self.sec.memory.replay_outbox(group_commit=32)
        self.assertEqual((r["replayed"], r["conflicts"]), (36, 4))
        self.assertEqual(_counts(self.sec), {"done": 36, "conflict": 4})


class LockScope(_AMPatched):
    delay = 0.2

    def test_tick_replay_does_not_hold_the_api_lock(self):
        _queue(self.sec, 5)
        self.sec.memory._gate_until = 0
        t = threading.Thread(target=self.sec.tick)
        t.start()
        time.sleep(0.1)  # tick is now inside an Agent-Memory call (0.2 s each)
        t0 = time.monotonic()
        with self.sec.lock:
            waited = time.monotonic() - t0
            self.sec.missions.create("AQ-M28-RC23-D", "concurrent write", "operator")
        t.join(30)
        self.assertLess(waited, 0.15, "RC2.2 held the API lock for the whole replay (~1 s here)")
        self.assertEqual(_counts(self.sec), {"done": 5})

    def test_concurrent_api_writes_and_replay(self):
        _queue(self.sec, 20)
        errors = []

        def writer(i):
            try:
                with self.sec.lock:
                    self.sec.missions.create(f"AQ-M28-RC23-W{i:02d}", "w", "operator")
                    self.sec.missions.transition(f"AQ-M28-RC23-W{i:02d}", "authorized", "operator")
            except Exception as exc:
                errors.append(exc)
        ts = [threading.Thread(target=writer, args=(i,)) for i in range(10)]
        rt = threading.Thread(target=self.sec.memory.replay_outbox)
        rt.start()
        for t in ts:
            t.start()
        for t in ts + [rt]:
            t.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM missions WHERE state='authorized'")["n"], 10)
        self.sec.memory.replay_outbox()
        self.assertEqual(_counts(self.sec).get("pending", 0), 0)
        self.assertEqual(self.sec.store.integrity(), "ok")


class StoreReuse(SecTestCase):
    def test_one_connection_and_nested_tx_is_a_savepoint(self):
        st = self.sec.store
        opened = st.stats["connections_opened"]
        for _ in range(50):
            st.one("SELECT 1 x")
        self.assertEqual(st.stats["connections_opened"], opened)
        with st.tx() as db:
            db.execute("INSERT INTO meta VALUES ('rc23-outer', '1')")
            with self.assertRaises(ValueError):
                with st.tx() as db2:
                    db2.execute("INSERT INTO meta VALUES ('rc23-inner', '1')")
                    raise ValueError("inner fails")
            with st.tx() as db3:
                db3.execute("INSERT INTO meta VALUES ('rc23-inner2', '1')")
        self.assertEqual(st.meta_get("rc23-outer"), "1")
        self.assertIsNone(st.meta_get("rc23-inner"))
        self.assertEqual(st.meta_get("rc23-inner2"), "1")

    def test_failed_tx_rolls_back_and_store_stays_usable(self):
        st = self.sec.store
        with self.assertRaises(sqlite3.IntegrityError):
            with st.tx() as db:
                db.execute("INSERT INTO meta VALUES ('dup', '1')")
                db.execute("INSERT INTO meta VALUES ('dup', '2')")
        self.assertIsNone(st.meta_get("dup"))
        st.meta_set("after", "ok")
        self.assertEqual(st.meta_get("after"), "ok")

    def test_close_and_reopen(self):
        st = self.sec.store
        st.close()
        self.assertEqual(st.meta_get("schema_version"), "2")

    def test_many_threads(self):
        st = self.sec.store

        def w(i):
            for j in range(20):
                with st.tx() as db:
                    db.execute("INSERT INTO meta VALUES (?, ?)", (f"t{i}-{j}", "v"))
        ts = [threading.Thread(target=w, args=(i,)) for i in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        self.assertEqual(st.one("SELECT COUNT(*) n FROM meta WHERE k LIKE 't%-%'")["n"], 160)

    def test_outbox_index_is_used(self):
        plan = self.sec.store.query("EXPLAIN QUERY PLAN SELECT o.id FROM memory_outbox o WHERE o.state='pending'"
                                    " ORDER BY o.id")
        self.assertTrue(any("memory_outbox_state_id" in r["detail"] for r in plan), plan)


if __name__ == "__main__":
    unittest.main(verbosity=2)
