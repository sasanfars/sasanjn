import unittest

from helpers import SecTestCase

from aqsec.approvals import ApprovalError
from aqsec.missions import MissionError


class ApprovalTests(SecTestCase):
    def test_approve_and_consume_once(self):
        aid = self.sec.approvals.request("transfer.external", {"x": 1}, "arena")
        self.sec.approvals.decide(aid, True, "operator")
        self.assertEqual(self.sec.approvals.consume(aid, "transfer.external")["params"], {"x": 1})
        with self.assertRaises(ApprovalError):  # replay
            self.sec.approvals.consume(aid, "transfer.external")

    def test_action_binding(self):
        aid = self.sec.approvals.request("transfer.external", {}, "arena")
        self.sec.approvals.decide(aid, True, "operator")
        with self.assertRaises(ApprovalError):
            self.sec.approvals.consume(aid, "qa.adapter.run")

    def test_pending_and_denied_cannot_be_consumed(self):
        a1 = self.sec.approvals.request("qa.adapter.run", {}, "arena")
        with self.assertRaises(ApprovalError):
            self.sec.approvals.consume(a1, "qa.adapter.run")
        self.sec.approvals.decide(a1, False, "operator")
        with self.assertRaises(ApprovalError):
            self.sec.approvals.consume(a1, "qa.adapter.run")

    def test_agents_cannot_decide_or_self_approve(self):
        aid = self.sec.approvals.request("transfer.external", {}, "arena")
        for actor in ("arena", "opencode", "unknown-agent", "system"):
            with self.assertRaises(ApprovalError):
                self.sec.approvals.decide(aid, True, actor)

    def test_double_decision_rejected(self):
        aid = self.sec.approvals.request("transfer.external", {}, "arena")
        self.sec.approvals.decide(aid, False, "operator")
        with self.assertRaises(ApprovalError):
            self.sec.approvals.decide(aid, True, "operator")

    def test_params_redacted(self):
        aid = self.sec.approvals.request("transfer.external", {"note": "ghp_" + "c" * 36}, "arena")
        self.assertNotIn("ghp_" + "c" * 36, self.sec.approvals.get(aid)["params"])


class MissionTests(SecTestCase):
    MID = "AQ-M28-TEST-1"

    def to_completed(self, assignee="opencode"):
        m = self.sec.missions
        m.create(self.MID, "demo", "operator")
        m.transition(self.MID, "authorized", "operator")
        m.transition(self.MID, "assigned", "operator", assignee=assignee)
        m.transition(self.MID, "running", assignee)
        m.transition(self.MID, "completed", assignee, claim={"says": "all tests pass"})
        return m

    def evidence(self):
        r = self.stored()
        return [{"sha256": r["sha256"], "name": r["name"], "computed_by_secretary": True}]

    def test_full_lifecycle_with_independent_acceptance(self):
        m = self.to_completed()
        self.assertEqual(m.get(self.MID)["completion_claim"]["trusted"], False)
        m.transition(self.MID, "evidence-received", "operator", evidence=self.evidence())
        r = m.transition(self.MID, "independently-accepted", "arena")
        self.assertEqual(r["state"], "independently-accepted")
        self.assertEqual(r["accepted_by"], "arena")
        states = [e["to_state"] for e in m.events_for(self.MID)]
        self.assertEqual(states[-2:], ["evidence-received", "independently-accepted"])

    def test_completion_is_not_acceptance(self):
        m = self.to_completed()
        with self.assertRaises(MissionError):
            m.transition(self.MID, "independently-accepted", "arena")  # no evidence stage

    def test_assignee_cannot_accept_own_work(self):
        m = self.to_completed(assignee="arena")
        m.transition(self.MID, "evidence-received", "operator", evidence=self.evidence())
        with self.assertRaises(MissionError):
            m.transition(self.MID, "independently-accepted", "arena")

    def test_agent_cannot_name_another_reviewer(self):
        m = self.to_completed(assignee="opencode")
        m.transition(self.MID, "evidence-received", "operator", evidence=self.evidence())
        with self.assertRaises(MissionError):
            m.transition(self.MID, "independently-accepted", "arena", reviewer="cline")

    def test_worker_without_accept_permission_denied(self):
        m = self.to_completed(assignee="arena")
        m.transition(self.MID, "evidence-received", "operator", evidence=self.evidence())
        with self.assertRaises(MissionError):
            m.transition(self.MID, "independently-accepted", "opencode")  # 'worker' profile lacks mission.accept

    def test_evidence_must_be_secretary_stored(self):
        m = self.to_completed()
        fake = [{"sha256": "a" * 64, "name": "claimed.txt", "computed_by_secretary": True}]
        with self.assertRaises(MissionError):
            m.transition(self.MID, "evidence-received", "operator", evidence=fake)
        with self.assertRaises(MissionError):
            m.transition(self.MID, "evidence-received", "operator", evidence=[])

    def test_only_assignee_reports_completion(self):
        m = self.sec.missions
        m.create(self.MID, "demo", "operator")
        m.transition(self.MID, "authorized", "operator")
        m.transition(self.MID, "assigned", "operator", assignee="opencode")
        with self.assertRaises(MissionError):
            m.transition(self.MID, "running", "arena")

    def test_invalid_transitions_and_ids(self):
        m = self.sec.missions
        m.create(self.MID, "demo", "operator")
        with self.assertRaises(MissionError):
            m.transition(self.MID, "completed", "operator")
        with self.assertRaises(MissionError):
            m.create("bad id; DROP", "x", "operator")
        with self.assertRaises(MissionError):
            m.create(self.MID, "dup", "operator")
        with self.assertRaises(MissionError):
            m.create("AQ-OTHER", "x", "opencode")  # agents cannot create missions

    def test_optimistic_version_conflict(self):
        m = self.sec.missions
        m.create(self.MID, "demo", "operator")
        v = m.get(self.MID)["version"]
        m.transition(self.MID, "authorized", "operator", expected_version=v)
        with self.assertRaises(MissionError):
            m.transition(self.MID, "failed", "operator", expected_version=v)

    def test_unobservable_sweep_and_resume(self):
        ms = self.sec.missions
        ms.create(self.MID, "demo", "operator")
        ms.transition(self.MID, "authorized", "operator")
        ms.transition(self.MID, "assigned", "operator", assignee="opencode")
        ms.transition(self.MID, "running", "opencode")
        moved = ms.sweep_unobservable(now=ms.get(self.MID)["last_seen_at"] + 10 ** 6)
        self.assertEqual(moved, [self.MID])
        self.assertEqual(ms.get(self.MID)["state"], "temporarily-unobservable")
        ms.transition(self.MID, "running", "opencode", "heartbeat resumed")
        self.assertEqual(ms.get(self.MID)["state"], "running")

    def test_waiting_human_raises_pet_and_notification(self):
        self.sec.pet.acknowledge()  # seeded critical defect CB-SG-1 otherwise (correctly) outranks
        ms = self.sec.missions
        ms.create(self.MID, "demo", "operator")
        ms.transition(self.MID, "authorized", "operator")
        ms.transition(self.MID, "assigned", "operator", assignee="opencode")
        ms.transition(self.MID, "waiting-human", "opencode", "needs owner login")
        self.assertEqual(self.sec.pet.current()["state"], "human-required")
        self.assertTrue(any(p.get("mission_id") == self.MID for p in self.sec.state()["pending_human"]))


if __name__ == "__main__":
    unittest.main()
