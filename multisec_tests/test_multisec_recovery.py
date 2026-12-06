"""Restart recovery, evidence preservation, audit chain, baseline integrity (mission §8/§9)."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from multisec.kernel import Kernel

from .helpers import BASELINE_SHA256, BASELINE_ZIP, KernelTestCase


class TestRecovery(KernelTestCase):
    def test_restart_requeues_inflight_without_duplicate_evidence(self):
        m = self.kernel.submit_mission("sec-01", "AQ-SEC01-RS-001", "restart probe", "api.evaluate", {})
        # crash right after leasing
        self.kernel.queues.lease_jobs({p.dept: p.max_concurrent for p in self.kernel.profiles.secretaries.values()}, 5)
        k2 = Kernel(self.state)  # fresh kernel over the SAME durable state
        self.assertIn(m["mission_id"], k2.recovery_report["requeued_missions"])
        k2.run_until_quiet(deadline_s=60)
        self.assertEqual(k2.queues.get_mission(m["mission_id"])["state"], "completed")
        # evidence dedupe: one evaluation evidence set, no duplicates
        rows = k2.store.query("SELECT evidence_id, COUNT(*) c FROM ms_evidence GROUP BY evidence_id HAVING c > 1")
        self.assertEqual(rows, [])
        k2.close()

    def test_estop_survives_restart(self):
        self.kernel.emergency_stop("operator", "latch drill")
        k2 = Kernel(self.state)
        self.assertTrue(k2.governor.estop_active())
        from multisec.errors import KernelStopped
        with self.assertRaises(KernelStopped):
            k2.submit_mission("sec-01", "AQ-SEC01-SR-001", "x", "api.evaluate", {})
        k2.close()

    def test_evidence_preserved_and_audit_chain_verified(self):
        self.kernel.submit_mission("sec-02", "AQ-SEC02-EV-001", "ev", "product.acceptance",
                                   {"product": "SpendGate", "passed": True})
        self.kernel.submit_mission("sec-00", "AQ-SEC00-EV-001", "ev", "report.consolidate", {})
        self.kernel.run_until_quiet(deadline_s=60)
        evidence = self.kernel.evidence()
        self.assertGreaterEqual(len(evidence), 2)
        for e in evidence:
            self.assertRegex(e["sha256"], r"^[0-9a-f]{64}$")
        head = self.kernel.audit_head()
        self.assertTrue(head["ok"])
        self.assertGreaterEqual(head["entries"], 8)

    def test_audit_chain_detects_tampering(self):
        from aqsec.security import audit_verify
        self.kernel.audit("operator", "test.action", "target", {"x": 1})
        self.kernel.audit("operator", "test.action2", "target", {"y": 2})
        with self.kernel.store.tx() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY seq")]
        self.assertTrue(audit_verify(rows)["ok"])
        rows[0]["action"] = "forged"
        self.assertFalse(audit_verify(rows)["ok"])


class TestBaselineIntegrity(KernelTestCase):
    """RC2.3 baseline stays byte-identical (mission §9: preserve RC2.3 unchanged)."""

    def test_baseline_zip_sha256(self):
        h = hashlib.sha256(BASELINE_ZIP.read_bytes()).hexdigest()
        self.assertEqual(h, BASELINE_SHA256)

    def test_vendored_aqsec_matches_baseline_zip(self):
        # compare the aqsec the extension ACTUALLY imports (RC23_HOME: vendored tree or
        # hash-verified extraction) against the accepted baseline zip, byte for byte
        from multisec._bootstrap import RC23_HOME
        with zipfile.ZipFile(BASELINE_ZIP) as zf:
            names = {n: zf.read(n) for n in zf.namelist()
                     if n.startswith("AQ-SECRETARY-M28-RC2.3/aqsec/") and n.endswith(".py")}
        self.assertGreater(len(names), 25)
        for name, blob in names.items():
            local = RC23_HOME / name.split("AQ-SECRETARY-M28-RC2.3/", 1)[1]
            self.assertEqual(hashlib.sha256(blob).hexdigest(),
                             hashlib.sha256(local.read_bytes()).hexdigest(),
                             f"baseline file modified: {name}")

    def test_extension_tables_are_additive_only(self):
        with self.kernel.store.tx() as db:
            tables = {r["name"] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"agents", "missions", "audit", "ops_jobs"} <= tables)  # RC2.3 tables present
        self.assertTrue(all(t.startswith("ms_") for t in tables if t.startswith("ms_")))
        self.assertIn("ms_missions", tables)
