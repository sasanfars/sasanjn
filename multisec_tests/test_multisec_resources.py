"""Resource governance: budgets, bounded concurrency, idle sweep, estop gating (mission §6)."""

from __future__ import annotations

import threading
import time

from multisec.errors import BudgetExceeded, KernelStopped

from .helpers import KernelTestCase


class TestResources(KernelTestCase):
    def test_budget_exhaustion_parks_job_waiting_human(self):
        # drain SEC-01's model budget
        self.kernel.governor.consume("api-intelligence", model_units=19.9)
        m = self.kernel.submit_mission("sec-01", "AQ-SEC01-BUD-001", "budget probe", "api.evaluate", {})
        self.kernel.run_until_quiet(deadline_s=30)
        row = self.kernel.store.one("SELECT state, error FROM ms_jobs WHERE mission_id=?", (m["mission_id"],))
        self.assertEqual(row["state"], "waiting-human")
        self.assertIn("budget", row["error"].lower())
        # and the mission is waiting-human, not failed
        self.assertEqual(self.kernel.queues.get_mission(m["mission_id"])["state"], "waiting-human")

    def test_bounded_concurrency_never_exceeds_pool(self):
        max_seen = {"n": 0}
        lock = threading.Lock()
        original = self.kernel.profiles.runtime["max_workers"]
        self.kernel.profiles.runtime["max_workers"] = 2
        self.kernel.governor.rt["max_workers"] = 2
        seen = set()

        import multisec.secretaries as sec_mod
        orig = sec_mod.api_evaluate

        def spy(kernel, job):
            with lock:
                seen.add(threading.current_thread().name)
                max_seen["n"] = max(max_seen["n"], len([t for t in threading.enumerate()
                                                        if t.name.startswith("ms-worker")]))
            time.sleep(0.15)
            return orig(kernel, job)

        sec_mod.api_evaluate = spy
        self.kernel.handlers["api.evaluate"] = ("SEC-01", spy)
        try:
            for i in range(6):
                self.kernel.submit_mission("sec-01", f"AQ-SEC01-CC-{i:03d}", "cc", "api.evaluate", {})
            self.kernel.run_until_quiet(deadline_s=60)
        finally:
            sec_mod.api_evaluate = orig
            self.kernel.handlers["api.evaluate"] = ("SEC-01", orig)
            self.kernel.profiles.runtime["max_workers"] = original
            self.kernel.governor.rt["max_workers"] = original
        self.assertLessEqual(max_seen["n"], 2)
        self.assertEqual(self.kernel.queues.stats()["api-intelligence"]["failed"], 0)

    def test_idle_sweep_deactivates_inactive_departments(self):
        self.kernel.profiles.runtime["idle_deactivate_seconds"] = 0.05
        self.kernel.governor.rt["idle_deactivate_seconds"] = 0.05
        self.kernel.submit_mission("sec-01", "AQ-SEC01-IDLE-001", "idle", "api.evaluate", {})
        self.kernel.run_until_quiet(deadline_s=30)  # its final idle_sweep() deactivates the quiet dept
        self.assertEqual(self.kernel.store.one("SELECT state FROM ms_secretaries WHERE sec_id='SEC-01'")["state"],
                         "idle")
        # work touches the department again -> active, then idles out once more
        self.kernel.governor.touch("SEC-01")
        self.assertEqual(self.kernel.store.one("SELECT state FROM ms_secretaries WHERE sec_id='SEC-01'")["state"],
                         "active")
        time.sleep(0.2)
        swept = self.kernel.governor.idle_sweep()
        self.assertIn("SEC-01", swept)
        self.assertEqual(self.kernel.store.one("SELECT state FROM ms_secretaries WHERE sec_id='SEC-01'")["state"],
                         "idle")

    def test_estop_refuses_all_writes_until_owner_clears(self):
        from multisec.errors import KernelStopped as KS
        self.kernel.emergency_stop("sec-00", "test drill")
        with self.assertRaises(KS):
            self.kernel.submit_mission("sec-01", "AQ-SEC01-ES-001", "x", "api.evaluate", {})
        self.assertEqual(self.kernel.governor.estop_active(), True)
        with self.assertRaises(KS):
            self.kernel.governor.estop_clear("sec-03")
        self.kernel.emergency_clear("operator")
        m = self.kernel.submit_mission("sec-01", "AQ-SEC01-ES-001", "x", "api.evaluate", {})
        self.assertEqual(m["dept"], "api-intelligence")

    def test_estop_preserves_running_jobs_and_resumes(self):
        m = self.kernel.submit_mission("sec-03", "AQ-SEC03-ES-001", "estop resume", "dev.build",
                                       {"project": "QUANTIX", "step": 1, "steps": 1})
        self.kernel.queues.lease_jobs({p.dept: p.max_concurrent for p in self.kernel.profiles.secretaries.values()}, 5)
        self.kernel.emergency_stop("sec-00", "mid-flight")
        row = self.kernel.store.one("SELECT state FROM ms_jobs WHERE mission_id=?", (m["mission_id"],))
        self.assertEqual(row["state"], "estopped")
        self.kernel.emergency_clear("operator")
        row = self.kernel.store.one("SELECT state FROM ms_jobs WHERE mission_id=?", (m["mission_id"],))
        self.assertEqual(row["state"], "queued")
        self.kernel.run_until_quiet(deadline_s=30)
        self.assertEqual(self.kernel.queues.get_mission(m["mission_id"])["state"], "completed")

    def test_budget_cap_from_profile(self):
        budgets = {b["dept"]: b for b in self.kernel.governor.budgets()}
        self.assertEqual(budgets["api-intelligence"]["model_units_max"], 20.0)
        with self.assertRaises(BudgetExceeded):
            self.kernel.governor.check_budget("api-intelligence", model_units=20.1)
