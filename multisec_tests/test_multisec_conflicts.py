"""Artifact write locks, conflict recording, owner escalation (mission §4/§8)."""

from __future__ import annotations

from multisec.errors import ArtifactConflict

from .helpers import KernelTestCase


class TestConflicts(KernelTestCase):
    def test_profile_ownership_prevents_foreign_writes(self):
        self.kernel.perms.check_writable(self.kernel.store, "sec-02", "product:spendgate")  # owner OK
        with self.assertRaises(ArtifactConflict):
            self.kernel.perms.check_writable(self.kernel.store, "sec-03", "product:spendgate")
        with self.assertRaises(ArtifactConflict):
            self.kernel.perms.check_writable(self.kernel.store, "sec-01", "dev:quantix")
        self.kernel.perms.check_writable(self.kernel.store, "sec-03", "dev:quantix")  # owner OK

    def test_claim_conflict_records_and_escalates(self):
        with self.assertRaises(ArtifactConflict):
            self.kernel.perms.claim(self.kernel.store, "sec-03", "product:pyescrow-sdk")
        cid = self.kernel.record_conflict("artifact-write", "product:pyescrow-sdk", "SEC-03", "SEC-02",
                                          "test: blocked claim")
        conflicts = self.kernel.conflicts(open_only=True)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["requester"], "SEC-03")
        # escalation reached SEC-00
        msgs = self.kernel.bus.inbox("SEC-00")
        self.assertTrue(any(m["kind"] == "escalation" for m in msgs))
        # owner notification created
        self.assertTrue(self.kernel.store.one("SELECT COUNT(*) c FROM notifications")["c"] >= 1)

    def test_conflict_resolution_requires_owner_approval(self):
        cid = self.kernel.record_conflict("artifact-write", "report:consolidated", "SEC-01", "SEC-00", "test")
        self.kernel.submit_mission("sec-00", "AQ-SEC00-CR-001", "resolve", "conflict.resolve",
                                   {"conflict_id": cid})
        self.kernel.run_until_quiet(deadline_s=30)
        pending = self.kernel.approvals.pending()
        self.assertTrue(any(a["action"] == "conflict.resolve" for a in pending))
        row = self.kernel.store.one("SELECT state FROM ms_conflicts WHERE id=?", (cid,))
        self.assertEqual(row["state"], "awaiting-owner")

    def test_release_never_auto_authorized(self):
        self.kernel.submit_mission("sec-02", "AQ-SEC02-REL-001", "acceptance", "product.acceptance",
                                   {"product": "PyEscrow SDK", "passed": True})
        self.kernel.run_until_quiet(deadline_s=30)
        row = self.kernel.store.one("SELECT * FROM ms_products WHERE product_id='product:pyescrow-sdk'")
        self.assertEqual(row["release_state"], "pending-owner-acceptance")
        self.assertNotEqual(row["release_state"], "released")
        # with defects -> no-go
        self.kernel.submit_mission("sec-02", "AQ-SEC02-REL-002", "acceptance2", "product.acceptance",
                                   {"product": "SpendGate", "passed": False, "severity": "S1-critical"})
        self.kernel.run_until_quiet(deadline_s=30)
        row = self.kernel.store.one("SELECT * FROM ms_products WHERE product_id='product:spendgate'")
        self.assertEqual(row["release_state"], "no-go")
