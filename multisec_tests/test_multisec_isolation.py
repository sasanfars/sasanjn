"""Permission isolation + memory isolation + approval-gated knowledge (mission §8)."""

from __future__ import annotations

from multisec.errors import ArtifactConflict, PermissionDenied, ScopeViolation

from .helpers import KernelTestCase


class TestIsolation(KernelTestCase):
    def test_cross_department_mission_creation_denied(self):
        for principal, dept in (("sec-01", "commercial-product"), ("sec-02", "api-intelligence"),
                                ("sec-03", "coordination"), ("sec-04", "product-development")):
            with self.assertRaises(PermissionDenied):
                self.kernel.perms.require(principal, "mission.create", target_dept=dept)

    def test_coordinator_actions_sec00_only(self):
        for principal in ("sec-01", "sec-02", "sec-03", "sec-04"):
            with self.assertRaises(PermissionDenied):
                self.kernel.perms.require(principal, "report.consolidate")
            with self.assertRaises(PermissionDenied):
                self.kernel.perms.require(principal, "resources.allocate")
            with self.assertRaises(PermissionDenied):
                self.kernel.perms.require(principal, "estop.raise")
        self.kernel.perms.require("sec-00", "report.consolidate")  # allowed, no raise

    def test_unknown_action_and_principal_fail_closed(self):
        self.assertFalse(self.kernel.perms.allowed("sec-01", "nonexistent.action"))
        self.assertFalse(self.kernel.perms.allowed("nobody", "mission.create"))
        self.assertFalse(self.kernel.perms.allowed("sec-01", "product.release.authorize"))
        self.assertFalse(self.kernel.perms.allowed("sec-02", "product.release.authorize"))

    def test_private_memory_is_department_scoped(self):
        self.kernel.memory.write_private("sec-01", "note:1", "SEC-01 private content")
        self.kernel.memory.write_private("sec-02", "note:1", "SEC-02 private content")
        row1 = self.kernel.memory.read_private("sec-01", "note:1")
        row2 = self.kernel.memory.read_private("sec-02", "note:1")
        self.assertEqual(row1["dept"], "api-intelligence")
        self.assertEqual(row2["dept"], "commercial-product")
        self.assertIn("SEC-01 private", row1["content"])
        self.assertIn("SEC-02 private", row2["content"])
        # SEC-01 can never see SEC-02's row: the same key resolves inside its own dept only
        self.assertIsNone(self.kernel.memory.read_private("sec-01", "sec-02:note:1"))
        # dept filter holds for lists
        self.assertTrue(all(r["dept"] == "api-intelligence" for r in self.kernel.memory.list_private("sec-01")))

    def test_knowledge_registration_is_owner_approved(self):
        # only SEC-04 proposes
        with self.assertRaises(ScopeViolation):
            self.kernel.memory.propose_knowledge("sec-03", "hostile", "content", "probe",
                                                 approver=self.kernel.approvals)
        res = self.kernel.memory.propose_knowledge("sec-04", "Idea A", "content A", "synthetic",
                                                   approver=self.kernel.approvals)
        entry_id, approval_id = res["entry_id"], res["approval_id"]
        self.assertEqual(self.kernel.memory.knowledge_status()["counts"].get("proposed"), 1)
        # not official until the owner approval is consumed
        self.assertEqual(self.kernel.memory.read_knowledge("sec-01", "Idea"), [])
        self.kernel.approvals.decide(approval_id, True, "operator", "test")
        self.kernel.memory.register_knowledge(entry_id, approval_id)
        self.assertEqual(len(self.kernel.memory.read_knowledge("sec-01", "Idea")), 1)

    def test_brainstorming_not_auto_registered(self):
        self.kernel.submit_mission("sec-04", "AQ-SEC04-NB-001", "brainstorm", "info.classify",
                                   {"title": "casual idea", "content": "just a thought", "source": "chat",
                                    "register_as_idea": False})
        self.kernel.run_until_quiet(deadline_s=30)
        self.assertEqual(self.kernel.memory.knowledge_status()["counts"], {})  # nothing registered/proposed
        # but it is in SEC-04 private memory
        self.assertTrue(len(self.kernel.memory.list_private("sec-04")) >= 1)

    def test_duplicate_info_detection(self):
        self.kernel.submit_mission("sec-04", "AQ-SEC04-DUP-001", "first", "info.classify",
                                   {"title": "X", "content": "same content", "source": "s1",
                                    "register_as_idea": True})
        self.kernel.run_until_quiet(deadline_s=30)
        # second, identical content -> duplicate detected, no second proposal
        self.kernel.submit_mission("sec-04", "AQ-SEC04-DUP-002", "second", "info.classify",
                                   {"title": "X", "content": "same content", "source": "s2",
                                    "register_as_idea": True})
        self.kernel.run_until_quiet(deadline_s=30)
        rows = self.kernel.store.query("SELECT * FROM ms_knowledge")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "proposed")

    def test_message_matrix_enforced(self):
        from multisec.errors import PermissionDenied, UnknownPrincipal
        self.kernel.bus.send("SEC-03", "SEC-02", "request", "dependency check")  # allowed by matrix
        self.kernel.bus.send("SEC-03", "SEC-00", "escalation", "problem")  # escalation to SEC-00 allowed
        with self.assertRaises(PermissionDenied):
            self.kernel.bus.send("SEC-01", "SEC-03", "request", "not allowed by matrix")
        with self.assertRaises(PermissionDenied):
            self.kernel.bus.send("SEC-01", "SEC-02", "escalation", "escalations go to SEC-00")
        with self.assertRaises(UnknownPrincipal):
            self.kernel.bus.send("SEC-01", "SEC-99", "request", "unknown target")

    def test_estop_clear_is_owner_only(self):
        from multisec.errors import KernelStopped
        self.kernel.emergency_stop("sec-00", "test")
        with self.assertRaises(KernelStopped):
            self.kernel.governor.estop_clear("sec-00")
        self.kernel.governor.estop_clear("operator")
        self.assertFalse(self.kernel.governor.estop_active())
