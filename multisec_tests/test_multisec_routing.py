"""Mission routing, dedupe, namespace enforcement, backpressure (mission §8)."""

from __future__ import annotations

from multisec.errors import Backpressure, DuplicateMission, ScopeViolation
from multisec.profiles import ProfileError, ProfileSet

from .helpers import KernelTestCase, PROFILES


class TestRouting(KernelTestCase):
    def test_mission_routes_to_correct_department(self):
        cases = [
            ("sec-01", "AQ-SEC01-R-001", "api.evaluate", {}),
            ("sec-02", "AQ-SEC02-R-001", "product.acceptance", {"product": "SpendGate", "passed": True}),
            ("sec-03", "AQ-SEC03-R-001", "dev.build", {"project": "QUANTIX", "steps": 1}),
            ("sec-04", "AQ-SEC04-R-001", "info.classify", {"title": "t", "content": "c"}),
            ("sec-00", "AQ-SEC00-R-001", "report.consolidate", {}),
        ]
        expected = ["api-intelligence", "commercial-product", "product-development",
                    "knowledge-innovation", "coordination"]
        for (principal, mid, kind, payload), dept in zip(cases, expected):
            m = self.kernel.submit_mission(principal, mid, "t", kind, payload)
            self.assertEqual(m["dept"], dept)

    def test_duplicate_mission_refused_by_idem_key(self):
        self.kernel.submit_mission("sec-01", "AQ-SEC01-D-001", "t", "api.evaluate", {})
        with self.assertRaises(DuplicateMission):
            self.kernel.submit_mission("sec-01", "AQ-SEC01-D-001", "t again", "api.evaluate", {})
        # explicit shared idem key across departments also refuses
        self.kernel.submit_mission("sec-02", "AQ-SEC02-D-001", "t", "product.acceptance",
                                   {"product": "SpendGate", "passed": True}, idem_key="shared-key")
        with self.assertRaises(DuplicateMission):
            self.kernel.submit_mission("sec-03", "AQ-SEC03-D-001", "t", "dev.build",
                                       {"steps": 1}, idem_key="shared-key")

    def test_namespace_enforced(self):
        with self.assertRaises(ScopeViolation):
            self.kernel.submit_mission("sec-01", "AQ-SEC02-STEAL-001", "steal", "api.evaluate", {})
        with self.assertRaises(ScopeViolation):
            self.kernel.submit_mission("sec-02", "AQ-SEC02-STEAL-001", "steal", "api.evaluate", {})

    def test_handler_ownership_enforced(self):
        from multisec.errors import ScopeViolation
        with self.assertRaises(ScopeViolation):
            self.kernel.submit_mission("sec-04", "AQ-SEC04-W-001", "w", "dev.build", {"steps": 1})

    def test_backpressure_refuses_when_queue_full(self):
        # shrink the cap for the test
        self.kernel.profiles.runtime["queue_max_depth"] = 2
        self.kernel.queues.max_depth = 2
        self.kernel.submit_mission("sec-01", "AQ-SEC01-BP-001", "bp", "api.evaluate", {})
        self.kernel.submit_mission("sec-01", "AQ-SEC01-BP-002", "bp", "api.evaluate", {})
        with self.assertRaises(Backpressure):
            self.kernel.submit_mission("sec-01", "AQ-SEC01-BP-003", "bp", "api.evaluate", {})

    def test_profile_validation_fail_closed(self):
        import json
        import tempfile
        base = json.loads(PROFILES.read_text(encoding="utf-8"))
        cases = []
        bad_scope = json.loads(json.dumps(base))
        bad_scope["scope"] = "live"
        cases.append(bad_scope)
        bad_op = json.loads(json.dumps(base))
        bad_op["secretaries"][1]["permissions"].append("estop.clear")  # operator-only action
        cases.append(bad_op)
        bad_key = json.loads(json.dumps(base))
        del bad_key["secretaries"][3]["title"]
        cases.append(bad_key)
        bad_count = json.loads(json.dumps(base))
        bad_count["secretaries"] = bad_count["secretaries"][:4]
        cases.append(bad_count)
        bad_creds = json.loads(json.dumps(base))
        bad_creds["api_token"] = "not-a-real-token-just-a-key-name"
        cases.append(bad_creds)
        for i, case in enumerate(cases):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                json.dump(case, fh)
                path = fh.name
            with self.assertRaises(ProfileError, msg=f"case {i} did not fail closed"):
                ProfileSet.from_file(path)

    def test_runtime_values_clamped_not_crashing(self):
        import json
        import tempfile
        base = json.loads(PROFILES.read_text(encoding="utf-8"))
        base["runtime"]["max_workers"] = 0  # clamped to >= 1 (documented behaviour)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(base, fh)
            path = fh.name
        ps = ProfileSet.from_file(path)
        self.assertEqual(ps.runtime["max_workers"], 1)

    def test_unknown_principal_denied(self):
        from multisec.errors import UnknownPrincipal
        with self.assertRaises(UnknownPrincipal):
            self.kernel.submit_mission("intruder", "AQ-SEC01-X-999", "x", "api.evaluate", {})
