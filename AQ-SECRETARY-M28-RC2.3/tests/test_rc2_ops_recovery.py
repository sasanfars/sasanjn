"""RC2 modules O (Continuous Operations), Q (Autonomous Recovery), R (API pool readiness)."""

import threading
import time
import unittest

from helpers import SecTestCase

from aqsec.apipool import BudgetExceeded, PoolError, ProviderInvocationDisabled
from aqsec.ops import AgentUnavailable, OpsError, TransientError, UnknownOutcome

POOL = {"providers": [
    {"id": "mock-a", "name": "Mock A", "transport": "mock", "authorized": True, "priority": 1, "failover_allowed": True,
     "data_classes_allowed": ["L0", "L1"], "budget": {"daily_units": 5, "monthly_units": 50},
     "models": [{"id": "m-a", "capabilities": ["text", "code"]}]},
    {"id": "mock-b", "name": "Mock B", "transport": "mock", "authorized": True, "priority": 2, "failover_allowed": True,
     "data_classes_allowed": ["L0", "L1"], "budget": {"daily_units": 5, "monthly_units": 50},
     "models": [{"id": "m-b", "capabilities": ["text"]}]},
    {"id": "real-x", "name": "Real X", "transport": "openai-compatible", "authorized": True, "priority": 3,
     "failover_allowed": False, "data_classes_allowed": ["L0", "L1"], "budget": {"daily_units": 5, "monthly_units": 50},
     "models": [{"id": "x-1", "capabilities": ["text"]}]},
    {"id": "unauth", "name": "Unauthorized", "transport": "mock", "authorized": False, "priority": 0,
     "failover_allowed": True, "data_classes_allowed": ["L0", "L1"], "budget": {"daily_units": 5, "monthly_units": 50},
     "models": [{"id": "u", "capabilities": ["text"]}]},
]}


class OpsTests(SecTestCase):
    overrides = {"ops": {"cooldown_base_seconds": 0, "max_concurrent": 4, "max_per_agent": 1}}

    def test_idempotency_and_duplicate_prevention(self):
        ops = self.sec.ops
        a = ops.enqueue("noop", {"echo": 1}, "operator", "k1")
        b = ops.enqueue("noop", {"echo": 1}, "operator", "k1")
        self.assertEqual(a["id"], b["id"])
        self.assertTrue(b["idempotent"])
        with self.assertRaises(OpsError):
            ops.enqueue("noop", {"echo": 2}, "operator", "k1")
        ops.run_once()
        ops.run_once()
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM ops_runs WHERE job_id=?", (a["id"],))["n"], 1)

    def test_permission_enforced(self):
        with self.assertRaises(OpsError):
            self.sec.ops.enqueue("noop", {}, "opencode", "k")
        with self.assertRaises(OpsError):
            self.sec.ops.pause_mission("AQ-X", "opencode")

    def test_retry_limit_and_cooldown(self):
        ops = self.sec.ops
        calls = []

        def flaky(ctx):
            calls.append(1)
            raise TransientError("temporary")
        ops.register("flaky", flaky)
        ops.cfg["cooldown_base_seconds"] = 100
        j = ops.enqueue("flaky", {}, "operator", "f1", max_attempts=3)
        t0 = time.time()
        ops.run_once(t0)
        self.assertEqual(ops.get(j["id"])["status"], "queued")
        self.assertGreaterEqual(ops.get(j["id"])["run_epoch"], t0 + 99)
        ops.run_once(t0 + 1)  # cooling down
        self.assertEqual(len(calls), 1)
        ops.run_once(t0 + 1000)
        ops.run_once(t0 + 100000)
        self.assertEqual(ops.get(j["id"])["status"], "failed")
        self.assertEqual(len(calls), 3)

    def test_irreversible_unknown_outcome_is_never_repeated(self):
        ops = self.sec.ops
        calls = []

        def submit(ctx):
            calls.append(1)
            raise UnknownOutcome("connection dropped after request was sent")
        ops.register("external.submit", submit, irreversible=True)
        j = ops.enqueue("external.submit", {"x": 1}, "operator", "sub-1")
        for i in range(5):
            ops.run_once(time.time() + i * 10000)
        self.assertEqual(len(calls), 1)
        self.assertEqual(ops.get(j["id"])["status"], "unknown")
        self.assertTrue(self.sec.store.one("SELECT 1 x FROM gw_notifications WHERE kind='human-required' AND title LIKE '%not repeated%'"))
        with self.assertRaises(OpsError):
            ops.resolve_unknown(j["id"], "retry", "opencode")
        ops.resolve_unknown(j["id"], "succeeded", "operator", "checked remote: it went through")
        self.assertEqual(ops.get(j["id"])["status"], "succeeded")

    def test_reversible_unknown_retries(self):
        ops = self.sec.ops
        n = []

        def probe(ctx):
            n.append(1)
            if len(n) == 1:
                raise UnknownOutcome("timeout")
            return {"ok": True}
        ops.register("probe", probe)
        j = ops.enqueue("probe", {}, "operator", "p1")
        ops.run_once()
        ops.run_once(time.time() + 1)
        self.assertEqual(ops.get(j["id"])["status"], "succeeded")

    def test_blocked_agent_does_not_stop_others(self):
        ops = self.sec.ops
        ops.set_agent_available("opencode", False, "rate limited")
        a = ops.enqueue("noop", {"m": 1}, "operator", "a", mission_id="AQ-M-1", agent_id="opencode")
        b = ops.enqueue("noop", {"m": 2}, "operator", "b", mission_id="AQ-M-2", agent_id="chatgpt")
        c = ops.enqueue("noop", {"m": 3}, "operator", "c", mission_id="AQ-M-3", agent_id="codex")  # registry: blocked
        ops.run_once()
        self.assertEqual(ops.get(a["id"])["status"], "queued")
        self.assertEqual(ops.get(a["id"])["wait_reason"], "rate limited")
        self.assertEqual(ops.get(b["id"])["status"], "succeeded")
        self.assertEqual(ops.get(c["id"])["wait_reason"], "registry status blocked")
        ops.set_agent_available("opencode", True, "back")
        ops.run_once()
        self.assertEqual(ops.get(a["id"])["status"], "succeeded")

    def test_agent_unavailable_during_job_marks_agent(self):
        ops = self.sec.ops

        def gone(ctx):
            raise AgentUnavailable("agent did not answer")
        ops.register("agent.task", gone)
        j = ops.enqueue("agent.task", {}, "operator", "t1", agent_id="opencode")
        ops.run_once()
        self.assertEqual(ops.get(j["id"])["status"], "queued")
        self.assertFalse(ops.agent_available("opencode")[0])

    def test_concurrent_isolation_and_caps(self):
        ops = self.sec.ops
        gate = threading.Event()
        running = []

        def slow(ctx):
            running.append(ctx.job["agent_id"])
            gate.wait(5)
            return {}
        ops.register("slow", slow)
        for i, ag in enumerate(["opencode", "opencode", "chatgpt", "gemini", "cline"]):
            ops.enqueue("slow", {"i": i}, "operator", f"s{i}", mission_id=f"AQ-C-{i}", agent_id=ag)
        cands = ops._lease_candidates(time.time(), 10)
        agents = [c["agent_id"] for c in cands]
        self.assertEqual(len(cands), 4)  # max_concurrent
        self.assertEqual(agents.count("opencode"), 1)  # max_per_agent
        threads = [threading.Thread(target=ops._execute, args=(c,)) for c in cands]
        for t in threads:
            t.start()
        time.sleep(0.3)
        self.assertEqual(len(running), 4)
        gate.set()
        for t in threads:
            t.join()
        self.assertEqual(ops.run_once()[0]["status"], "succeeded")  # the 2nd opencode job runs afterwards

    def test_pause_mission_and_checkpoint(self):
        ops = self.sec.ops

        def staged(ctx):
            done = (ctx.job.get("checkpoint") and __import__("json").loads(ctx.job["checkpoint"]).get("stage")) or 0
            ctx.checkpoint({"stage": done + 1})
            if done == 0:
                raise TransientError("network blip after stage 1")
            return {"resumed_from": done}
        ops.register("staged", staged)
        j = ops.enqueue("staged", {}, "operator", "st", mission_id="AQ-P-1")
        ops.pause_mission("AQ-P-1", "operator", "owner away")
        ops.run_once()
        self.assertEqual(ops.get(j["id"])["wait_reason"], "mission paused")
        ops.resume_mission("AQ-P-1", "operator")
        ops.run_once()
        ops.run_once(time.time() + 1)
        import json
        self.assertEqual(json.loads(ops.get(j["id"])["result"]), {"resumed_from": 1})

    def test_network_degradation_flag(self):
        ops = self.sec.ops

        def net(ctx):
            raise ConnectionError("unreachable")
        ops.register("net", net, network=True)
        for i in range(3):
            ops.enqueue("net", {"i": i}, "operator", f"n{i}")
        ops.run_once()
        self.assertTrue(ops.network["degraded"])
        ops.register("net-ok", lambda ctx: {}, network=True)
        ops.enqueue("net-ok", {}, "operator", "ok1")
        ops.run_once(time.time() + 10 ** 6)
        self.assertFalse(ops.network["degraded"])

    def test_schedules_are_idempotent_per_slot_and_reversible_only(self):
        ops = self.sec.ops
        ops.register("irrev", lambda ctx: {}, irreversible=True)
        with self.assertRaises(OpsError):
            ops.add_schedule("bad", "irrev", {}, "operator", interval_seconds=60)
        with self.assertRaises(OpsError):
            ops.add_schedule("fast", "noop", {}, "operator", interval_seconds=1)
        s = ops.add_schedule("hb", "noop", {"echo": "hb"}, "operator", interval_seconds=60)
        t = s["next_epoch"]
        a = ops.schedule_tick(t)
        self.sec.store.tx  # noqa
        with self.sec.store.tx() as db:  # simulate a crash before next_epoch was advanced
            db.execute("UPDATE ops_schedules SET next_epoch=? WHERE name='hb'", (t,))
        b = ops.schedule_tick(t)
        self.assertEqual(a, b)  # same slot => same job (sched:hb:<slot>)

    def test_restart_recovery_persists_and_holds_irreversible(self):
        ops = self.sec.ops
        ops.register("external.submit", lambda ctx: {}, irreversible=True)
        r = ops.enqueue("noop", {"x": 1}, "operator", "rev")
        i = ops.enqueue("external.submit", {"x": 1}, "operator", "irr")
        q = ops.enqueue("noop", {"x": 2}, "operator", "queued-only")
        with self.sec.store.tx() as db:
            db.execute("UPDATE ops_jobs SET status='running' WHERE id IN (?,?)", (r["id"], i["id"]))
        # crash: no shutdown()
        sec2 = self.make()
        rep = sec2.recovery_report
        self.assertEqual(rep["previous_shutdown"], "unclean")
        self.assertEqual(sec2.ops.get(r["id"])["status"], "queued")
        self.assertEqual(sec2.ops.get(i["id"])["status"], "unknown")
        self.assertEqual(sec2.ops.get(q["id"])["status"], "queued")
        sec2.ops.register("external.submit", lambda ctx: {}, irreversible=True)
        sec2.ops.run_once()
        self.assertEqual(sec2.ops.get(i["id"])["status"], "unknown")
        self.assertEqual(sec2.ops.get(r["id"])["status"], "succeeded")
        sec2.shutdown()

    def test_safe_shutdown_marks_interrupted(self):
        ops = self.sec.ops
        ops.cfg["tick_seconds"] = 0.05
        gate = threading.Event()
        ops.register("long", lambda ctx: gate.wait(3) and {})
        ops.enqueue("long", {}, "operator", "L")
        ops.start()
        time.sleep(0.4)
        res = ops.stop(grace=0.2)
        gate.set()
        self.assertEqual(len(res["interrupted"]), 1)

    def test_background_loop_runs_jobs(self):
        ops = self.sec.ops
        ops.cfg["tick_seconds"] = 0.05
        j = ops.enqueue("noop", {}, "operator", "bg")
        ops.start()
        for _ in range(60):
            if ops.get(j["id"])["status"] == "succeeded":
                break
            time.sleep(0.05)
        ops.stop(1)
        self.assertEqual(ops.get(j["id"])["status"], "succeeded")


class RecoveryTests(SecTestCase):
    def test_transfer_readback_first_no_reupload(self):
        """Upload completed remotely but the process died before verification."""
        r = self.stored("deliver.txt", "deliver\n")
        t = self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.sec.transfers.process()  # uploads + verifies
        with self.sec.store.tx() as db:  # pretend the crash happened right after the bytes landed
            db.execute("UPDATE transfers SET state='in-progress', remote_id=NULL WHERE id=?", (t["id"],))
        up = self.sec.transfers.uploader
        calls = []
        orig = up.upload
        up.upload = lambda *a, **k: calls.append(1) or orig(*a, **k)
        sec2 = self.make()
        sec2.transfers.uploader.upload = lambda *a, **k: calls.append(1)
        row = sec2.store.one("SELECT * FROM transfers WHERE id=?", (t["id"],))
        self.assertEqual(row["state"], "verified")
        self.assertEqual(calls, [])
        ev = sec2.store.one("SELECT * FROM recovery_events WHERE kind='upload-unknown'")
        self.assertEqual(ev["outcome"], "verified-no-reupload")
        sec2.shutdown()

    def test_manual_route_unknown_upload_requires_human(self):
        r = self.stored("m.txt", "manual\n")
        t = self.sec.transfers.request(r["sha256"], "manual", "M28", "operator")
        with self.sec.store.tx() as db:
            db.execute("UPDATE transfers SET state='in-progress' WHERE id=?", (t["id"],))
        sec2 = self.make({"transfers": {"uploader": "manual"}})  # route without automated readback
        self.assertEqual(sec2.store.one("SELECT state FROM transfers WHERE id=?", (t["id"],))["state"], "unknown")
        sec2.recovery.run("tick")  # no repeated notification
        self.assertEqual(sec2.store.one("SELECT COUNT(*) n FROM recovery_events WHERE kind='upload-unknown'")["n"], 1)
        ok = sec2.transfers.record_manual_readback(t["id"], "drive-1", r["md5"], r["size"], "operator")
        self.assertEqual(ok["state"], "verified")
        sec2.shutdown()

    def test_corrupt_remote_copy_is_reuploaded(self):
        r = self.stored("c.txt", "corrupt-test\n")
        t = self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        with self.sec.store.tx() as db:
            db.execute("UPDATE transfers SET state='in-progress' WHERE id=?", (t["id"],))
        sec2 = self.make()
        self.assertEqual(sec2.store.one("SELECT state FROM transfers WHERE id=?", (t["id"],))["state"], "retry")
        self.assertEqual(sec2.transfers.process()[0]["state"], "verified")
        sec2.shutdown()

    def test_incomplete_tests_flagged(self):
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO qa_assignments (mission_id, suite, assignee, reviewer, state, at) VALUES (?,?,?,?,?,?)",
                       ("AQ-QA-1", "suite-a", "opencode", "arena", "assigned", "2026-01-01T00:00:00.000Z"))
        ev = self.sec.recovery.run("tick")
        self.assertTrue(any(e["kind"] == "qa-assignment-overdue" for e in ev))
        self.assertEqual(self.sec.recovery.run("tick"), [])  # flagged once


class ApiPoolTests(SecTestCase):
    def setUp(self):
        super().setUp()
        self.pool = self.sec.apipool
        self.pool.load(POOL)

    def test_example_catalogue_is_unauthorized(self):
        import json
        from helpers import SRC
        data = json.loads((SRC / "config/api-pool.example.json").read_text())
        self.assertTrue(all(not p["authorized"] for p in data["providers"]))

    def test_selection_budget_failover_and_mock_only(self):
        p = self.pool
        sel = p.select("text")
        self.assertEqual(sel["provider"], "mock-a")
        self.assertIn("unauth", sel["reasons_skipped"])
        with self.assertRaises(PoolError):
            p.select("text", classification="L3")
        p.invoke("mock-a", "m-a", "hi", units=5)
        with self.assertRaises(BudgetExceeded):
            p.invoke("mock-a", "m-a", "hi", units=1)
        self.assertEqual(p.select("text")["provider"], "mock-b")
        self.assertEqual(p.failover("mock-a", "text")["provider"], "mock-b")
        with self.assertRaises(PoolError):
            p.failover("mock-a", "text", policy_refusal=True)
        with self.assertRaises(PoolError):
            p.failover("real-x", "text")
        with self.assertRaises(ProviderInvocationDisabled):
            p.invoke("real-x", "x-1", "hi")

    def test_circuit_breaker(self):
        for _ in range(3):
            self.pool.record_result("mock-a", False, "timeout")
        self.assertFalse(self.pool.healthy("mock-a"))
        self.assertEqual(self.pool.select("text")["provider"], "mock-b")

    def test_provider_job_needs_explicit_approval(self):
        ops = self.sec.ops
        j = ops.enqueue("provider.invoke", {"model": "m-a", "prompt": "x"}, "operator", "pv1", provider="mock-a",
                        cost_units=1)
        ops.run_once()
        job = ops.get(j["id"])
        self.assertIn("approval 'provider.invoke' required", job["wait_reason"])
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM api_usage")["n"], 0)
        aid = self.sec.approvals.request("provider.invoke", {"provider": "mock-a"}, "operator")
        self.sec.approvals.decide(aid, True, "operator", "")
        j2 = ops.enqueue("provider.invoke", {"model": "m-a", "prompt": "y"}, "operator", "pv2", provider="mock-a",
                         cost_units=1, approval_id=aid)
        ops.run_once()
        self.assertEqual(ops.get(j2["id"])["status"], "succeeded")
        j3 = ops.enqueue("provider.invoke", {"model": "x-1", "prompt": "y"}, "operator", "pv3", provider="unauth",
                         cost_units=1, approval_id=aid)
        ops.run_once()
        self.assertEqual(ops.get(j3["id"])["status"], "failed")

    def test_import_pool_results_never_authorizes(self):
        res = self.pool.import_pool_results({"results": [{"provider": "unauth", "status": "ok"},
                                                         {"provider": "mock-b", "status": "fail"}]}, "operator")
        self.assertEqual(res["applied"], 2)
        self.assertFalse(self.pool.providers["unauth"]["authorized"])
        with self.assertRaises(PoolError):
            self.pool.import_pool_results({"results": [{"provider": "x", "note": "sk-" + "a" * 40}]}, "operator")


if __name__ == "__main__":
    unittest.main()
