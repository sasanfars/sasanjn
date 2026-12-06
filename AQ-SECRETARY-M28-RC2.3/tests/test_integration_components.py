"""Integration tests against the REAL recovered components (copies; originals untouched).

QA Adapter V1 (QA06), Agent-Memory V1.4, OpenCode Bridge P1, Model-Router V1.4.
Skipped automatically when the extracted components are not present.
"""

import json
import shutil
import sqlite3
import sys
import unittest
import uuid

from helpers import AM_DIR, MR_DIR, OC_DIR, QA_DIR, SecTestCase, need

from aqsec.channels import ChannelError
from aqsec.qa import QAError, verify_sealed_run


@need(QA_DIR)
class QAAdapterIntegration(SecTestCase):
    def setUp(self):
        super().setUp()
        self.qa_copy = self.tmp / "AQ-QA-Adapter-V1"
        shutil.copytree(QA_DIR, self.qa_copy, symlinks=True)

    def test_real_demo_runs_verified(self):
        expected = {"demo-benign": "PASS-VERIFIED", "demo-escape": "FAIL-VERIFIED:ISOLATION_FAILED",
                    "demo-fabricate": "FAIL-VERIFIED:FAILED", "demo-timeout": "FAIL-VERIFIED:TIMEOUT",
                    "demo-flood": "FAIL-VERIFIED:OUTPUT_LIMIT", "demo-exit": "FAIL-VERIFIED:AGENT_FAILED"}
        for run, verdict in expected.items():
            r = self.sec.qa.import_run(self.qa_copy / "runs" / run, "operator")
            self.assertEqual(r["verdict"], verdict, run)

    def test_fabricated_agent_claim_not_trusted(self):
        r = self.sec.qa.import_run(self.qa_copy / "runs" / "demo-fabricate", "operator")
        self.assertNotEqual(r["verdict"], "PASS-VERIFIED")  # agent claimed PASS; sealed evidence says FAILED

    def test_shipped_tamper_fixture_detected(self):
        r = self.sec.qa.import_run(self.qa_copy / "tests/runtime/tamper/runs/tamper-001", "operator")
        self.assertEqual(r["verdict"], "TAMPERED-OR-INCOMPLETE")
        self.assertIn("agent/events.jsonl", r["mismatches"])

    def test_fresh_tamper_detected_and_alerts(self):
        run = self.qa_copy / "runs" / "demo-benign"
        target = run / "run.json"
        target.chmod(0o644)
        target.write_text(target.read_text().replace('"PASSED"', '"PASSED" '))
        r = self.sec.qa.import_run(run, "operator")
        self.assertEqual(r["verdict"], "TAMPERED-OR-INCOMPLETE")
        self.assertEqual(self.sec.pet.current()["state"], "critical-defect")

    def test_resealed_forgery_with_trusted_claims_rejected(self):
        """Attacker rewrites run.json AND regenerates sums/seal: claims_trusted must still be rejected."""
        import hashlib
        run = self.qa_copy / "runs" / "demo-benign"
        rj = json.loads((run / "run.json").read_text())
        rj.setdefault("agent", {})["claims_trusted"] = True
        (run / "run.json").chmod(0o644)
        (run / "run.json").write_text(json.dumps(rj))
        lines = []
        for line in (run / "SHA256SUMS.txt").read_text().splitlines():
            d, rel = line.split(None, 1)
            rel = rel.strip().lstrip("*")
            lines.append(f"{hashlib.sha256((run / rel).read_bytes()).hexdigest()}  {rel}")
        raw = ("\n".join(lines) + "\n").encode()
        (run / "SHA256SUMS.txt").chmod(0o644)
        (run / "SHA256SUMS.txt").write_bytes(raw)
        seal = json.loads((run / "SEAL.json").read_text())
        seal["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        (run / "SEAL.json").chmod(0o644)
        (run / "SEAL.json").write_text(json.dumps(seal))
        self.assertEqual(self.sec.qa.import_run(run, "operator")["verdict"], "REJECTED-CLAIMS-TRUSTED")

    def test_missing_seal(self):
        self.assertFalse(verify_sealed_run(self.tmp)["seal_ok"])

    def test_unpermitted_agent_cannot_import(self):
        with self.assertRaises(QAError):
            self.sec.qa.import_run(self.qa_copy / "runs" / "demo-benign", "secretary-cherry")

    def test_independent_result_only_by_reviewer_and_verified_run(self):
        r = self.sec.qa.import_run(self.qa_copy / "runs" / "demo-benign", "operator")
        with self.assertRaises(QAError):
            self.sec.qa.assign("AQ-M28-QA", "synthetic-unit", "opencode", "opencode", "operator")
        a = self.sec.qa.assign("AQ-M28-QA", "synthetic-unit", "opencode", "arena", "operator")
        with self.assertRaises(QAError):
            self.sec.qa.record_independent_result(a["id"], "opencode", r["run_key"])
        with self.assertRaises(QAError):
            self.sec.qa.record_independent_result(a["id"], "arena", "no/such/run")
        self.assertEqual(self.sec.qa.record_independent_result(a["id"], "arena", r["run_key"])["state"], "passed")

    def test_adapter_execution_disabled_by_default(self):
        aid = self.sec.qa.request_run("operator", "qa-policy.json", "fixtures/synthetic-target", "synthetic-unit",
                                      "fake", "m28-run-001")
        self.sec.approvals.decide(aid, True, "operator")
        with self.assertRaises(QAError):
            self.sec.qa.execute_approved(aid)

    def test_approved_real_adapter_run_then_verified_import(self):
        sec = self.make({"components": {"qa_adapter_dir": str(self.qa_copy)},
                         "qa": {"allow_adapter_exec": True, "python": sys.executable}})
        with self.assertRaises(QAError):
            sec.qa.request_run("operator", "qa-policy.json", "x", "synthetic-unit", "fake", "bad id!")
        aid = sec.qa.request_run("operator", "qa-policy.json", "fixtures/synthetic-target", "synthetic-unit",
                                 "fake", "m28-run-001")
        with self.assertRaises(Exception):
            sec.qa.execute_approved(aid)  # not yet approved
        sec.approvals.decide(aid, True, "operator")
        out = sec.qa.execute_approved(aid, timeout=300)
        self.assertEqual(out["exit_code"], 0, out)
        r = sec.qa.import_run(self.qa_copy / "runs" / "m28-run-001", "operator")
        self.assertEqual(r["verdict"], "PASS-VERIFIED")
        with self.assertRaises(Exception):
            sec.qa.execute_approved(aid)  # approval replay refused
        sec.shutdown()

    def test_release_gate_and_pbt(self):
        self.assertEqual(self.sec.qa.release_gate("spendgate")["decision"], "NO-GO")
        hyp = self.tmp / "hyp.txt"
        hyp.write_text("Falsifying example: test_spend(amount=10001)\n1 failed")
        self.assertEqual(self.sec.qa.import_pbt(hyp, "hypothesis", "operator", "spendgate")["result"], "fail")
        fc = self.tmp / "fc.xml"
        fc.write_text('<testsuite tests="7" failures="0" errors="0"></testsuite>')
        self.assertEqual(self.sec.qa.import_pbt(fc, "fast-check", "operator", "pyescrow")["result"], "pass")
        with self.assertRaises(QAError):
            self.sec.qa.import_pbt(fc, "random-ai-tester", "operator")


@need(AM_DIR)
class AgentMemoryIntegration(SecTestCase):
    def setUp(self):
        super().setUp()
        self.am = self.tmp / "Agent-Memory"
        shutil.copytree(AM_DIR, self.am)
        self.sec = self.make({"components": {"agent_memory_dir": str(self.am)}})

    def am_rows(self, sql, args=()):
        con = sqlite3.connect(f"file:{self.am / 'aq_agent_memory.sqlite3'}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in con.execute(sql, args)]
        finally:
            con.close()

    def test_adapter_available_and_original_untouched(self):
        self.assertTrue(self.sec.memory.available, self.sec.memory.error)
        self.assertNotEqual(self.sec.memory.dir.resolve(), AM_DIR.resolve())

    def test_mission_mirror_follows_lifecycle(self):
        ms = self.sec.missions
        ms.create("AQ-M28-AM-1", "mirror test", "operator")
        self.assertEqual(self.am_rows("SELECT status FROM missions WHERE mission_id='AQ-M28-AM-1'")[0]["status"], "PENDING")
        ms.transition("AQ-M28-AM-1", "authorized", "operator")
        ms.transition("AQ-M28-AM-1", "assigned", "operator", assignee="opencode")
        ms.transition("AQ-M28-AM-1", "running", "opencode")
        self.assertEqual(self.am_rows("SELECT status FROM missions WHERE mission_id='AQ-M28-AM-1'")[0]["status"],
                         "IN_PROGRESS")
        self.assertEqual(ms.divergence(), [])

    def test_conflicting_am_mission_not_overwritten_and_reported(self):
        self.sec.memory.mod.register_mission(mission_id="AQ-M28-AM-2", title="owned by hub", agent="hub")
        self.sec.missions.create("AQ-M28-AM-2", "different title", "operator")
        am = self.am_rows("SELECT * FROM missions WHERE mission_id='AQ-M28-AM-2'")[0]
        self.assertEqual((am["title"], am["agent"]), ("owned by hub", "hub"))
        self.sec.missions.transition("AQ-M28-AM-2", "authorized", "operator")
        self.sec.missions.transition("AQ-M28-AM-2", "failed", "operator")
        self.assertTrue(self.sec.missions.divergence())  # reported, never auto-resolved

    def test_verified_evidence_vs_claims_separated(self):
        r = self.stored("AQ-M28-proof.txt", "proof")
        self.sec.memory.record_verified_evidence(r["name"], r["store_path"], r["sha256"], "sha256 by secretary", "AQ-M28")
        self.sec.memory.record_claim("agent says done", "opencode claims all pass", "opencode")
        cats = {row["category"] for row in self.am_rows("SELECT category FROM memory")}
        self.assertTrue({"EVIDENCE-VERIFIED", "CLAIM"} <= cats)
        asset = self.am_rows("SELECT * FROM assets WHERE sha256=?", (r["sha256"],))
        self.assertEqual(asset[0]["status"], "UNVERIFIED")  # AM keeps its own verification authority
        with self.assertRaises(ValueError):
            self.sec.memory.record_verified_evidence("x", "y", "not-a-sha", "m", None)

    def test_outbox_when_unavailable_then_replay(self):
        sec_off = self.make({"components": {"agent_memory_dir": ""}})
        self.assertFalse(sec_off.memory.available)
        sec_off.missions.create("AQ-M28-AM-3", "offline", "operator")
        self.assertGreaterEqual(sec_off.memory.status()["outbox_pending"], 1)
        sec_off.shutdown()
        sec_on = self.make({"components": {"agent_memory_dir": str(self.am)}})
        self.assertGreaterEqual(sec_on.recovery_report["memory_outbox"]["replayed"], 1)
        self.assertTrue(self.am_rows("SELECT * FROM missions WHERE mission_id='AQ-M28-AM-3'"))
        sec_on.shutdown()

    def test_am_classifier_reused(self):
        r = self.sec.archive.ingest(self.file("AQ-M28-x.py", "print(1)\n"))
        self.assertNotEqual(r["classification"], "")


@need(OC_DIR)
class OpenCodeIntegration(SecTestCase):
    def setUp(self):
        super().setUp()
        self.lab = self.tmp / "opencode-p1"
        shutil.copytree(OC_DIR, self.lab)

    def test_allocator_idempotent_uuid4(self):
        a = self.sec.opencode.allocate("job-1")
        b = self.sec.opencode.allocate("job-1")
        c = self.sec.opencode.allocate("job-2")
        self.assertEqual(a["request_id"], b["request_id"])
        self.assertTrue(b["idempotent"])
        self.assertNotEqual(a["request_id"], c["request_id"])
        self.assertEqual(uuid.UUID(a["request_id"]).version, 4)

    def test_scope_limits(self):
        for op, cls in (("shell.exec", "L1"), ("fixture.echo", "L3")):
            with self.assertRaises(ChannelError):
                self.sec.opencode.propose_enqueue("k-" + op, op, cls, "operator")

    def test_exec_disabled_by_default(self):
        p = self.sec.opencode.propose_enqueue("job-x", "fixture.echo", "L0", "operator")
        self.sec.approvals.decide(p["approval_id"], True, "operator")
        with self.assertRaises(ChannelError):
            self.sec.opencode.execute_approved(p["approval_id"])

    def test_real_lab_enqueue_with_approval(self):
        sec = self.make({"components": {"opencode_p1_dir": str(self.lab)},
                         "opencode_p1": {"allow_operator_exec": True, "python": sys.executable}})
        sec.opencode._lab(["setup"], timeout=120)
        p = sec.opencode.propose_enqueue("m28-echo-1", "fixture.echo", "L0", "operator", "AQ-M28")
        with self.assertRaises(Exception):
            sec.opencode.execute_approved(p["approval_id"])  # pending
        sec.approvals.decide(p["approval_id"], True, "operator")
        out = sec.opencode.execute_approved(p["approval_id"])
        self.assertEqual(out.get("request_id", p["request_id"]), p["request_id"])
        with self.assertRaises(Exception):
            sec.opencode.execute_approved(p["approval_id"])  # replay
        st = sec.opencode.status()
        self.assertTrue(st["available"])
        sec.shutdown()


@need(MR_DIR)
class RouterViewIntegration(SecTestCase):
    def test_read_only_router_view(self):
        mr = self.tmp / "Model-Router"
        shutil.copytree(MR_DIR, mr)
        before = {p.name: p.read_bytes() for p in mr.glob("*.sqlite3")}
        sec = self.make({"components": {"model_router_dir": str(mr)}})
        st = sec.router_view.status()
        self.assertTrue(st["available"])
        self.assertIn("RADAR_UNAVAILABLE", json.dumps(st))  # MI-01 reported, not faked
        advice = sec.intel.advise_model("text", sec.router_view)
        self.assertEqual(advice["label"], "unverified-model-output")
        after = {p.name: p.read_bytes() for p in mr.glob("*.sqlite3")}
        self.assertEqual(before, after)
        sec.shutdown()


if __name__ == "__main__":
    unittest.main()
