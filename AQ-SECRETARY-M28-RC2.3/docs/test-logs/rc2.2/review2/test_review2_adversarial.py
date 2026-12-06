"""RC2.2 Review 2 - adversarial engineering pass (Arena; NOT an external audit).

Different inputs than Review 1: the REAL Agent-Memory V1.4 module (fresh fixture copy), a lock held by
a separate OS process, hard process death between apply and commit, clock skew, hostile targets for the
mock uploader, path/SID injection for the ACL plan, SDDL fuzzing. Run with:
  AQ_SRC=<rc2.2 tree> AQ_AM=<fresh writable Agent-Memory copy> python -B -m unittest -v test_review2_adversarial
Each test states the invariant; a failure here is a finding (recorded in REVIEW-2 report), not hidden.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC = Path(os.environ["AQ_SRC"]).resolve()
AM_SRC = Path(os.environ["AQ_AM"]).resolve()
sys.path.insert(0, str(SRC / "tests"))
sys.path.insert(0, str(SRC))

from helpers import SecTestCase  # noqa: E402


def am_copy(tmp: Path) -> Path:
    d = tmp / "Agent-Memory"
    shutil.copytree(AM_SRC, d)
    return d


def hold_exclusive(db: Path, seconds: float) -> subprocess.Popen:
    """A SEPARATE PROCESS holds BEGIN EXCLUSIVE (a different connection, as in production contention)."""
    code = ("import sqlite3,sys,time;c=sqlite3.connect(sys.argv[1],isolation_level=None);"
            "c.execute('BEGIN EXCLUSIVE');print('locked',flush=True);time.sleep(float(sys.argv[2]));c.rollback()")
    p = subprocess.Popen([sys.executable, "-c", code, str(db), str(seconds)], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "locked"
    p.stdout.close()
    return p


def am_db(d: Path) -> Path:
    return d / "aq_agent_memory.sqlite3"


def am_missions(d: Path, mid: str) -> int:
    con = sqlite3.connect(am_db(d))
    try:
        return con.execute("SELECT COUNT(*) FROM missions WHERE mission_id=?", (mid,)).fetchone()[0]
    finally:
        con.close()


class R2DurableReplayRealAgentMemory(SecTestCase):
    def make(self, extra=None):
        if not hasattr(self, "_am"):
            self._am = am_copy(self.tmp)
        e = {"components": {"agent_memory_dir": str(self._am)}}
        if extra:
            e.update(extra)
        return super().make(e)

    def test_lock_from_another_process_then_release_exactly_once(self):
        self.assertTrue(self.sec.memory.available, "real Agent-Memory must load")
        mid = "AQ-M28-R2-LOCK"
        # Agent-Memory connects with timeout=10 s: the external lock must outlast BOTH the live write and one
        # replay attempt (run 1 used 6 s - the live write simply waited and succeeded: harness error R2-F5).
        p = hold_exclusive(am_db(self._am), 28)
        try:
            self.sec.missions.create(mid, "lock contention", "operator")  # live write times out -> queued
            r = self.sec.memory.replay_outbox()
            self.assertEqual(r["replayed"], 0)
            self.assertGreaterEqual(r["retry"], 1)
        finally:
            p.wait(30)
        rows = self.sec.store.query("SELECT state FROM memory_outbox")
        self.assertTrue(rows and all(r["state"] == "pending" for r in rows), rows)
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], len(rows))
        self.assertEqual(am_missions(self._am, mid), 1)
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 0)

    def test_hard_crash_between_apply_and_commit_reapplies_without_duplicate(self):
        mid = "AQ-M28-R2-CRASH"
        self.sec.memory.mod = None
        self.sec.missions.create(mid, "crash window", "operator")
        cfg = self.tmp / "crash.json"
        cfg.write_text(json.dumps({"state_dir": str(self.tmp / "state"),
                                   "components": {"agent_memory_dir": str(self._am)},
                                   "transfers": {"mock_remote_dir": str(self.tmp / "remote")}}))
        self.sec.shutdown()
        code = ("import os,sys;sys.path.insert(0,sys.argv[1]);from aqsec.config import load;"
                "from aqsec import memory as M;"
                "M.AgentMemory._record=lambda *a,**k: os._exit(9);"  # die after the AM write, before commit
                "from aqsec.app import Secretary;Secretary(load(sys.argv[2]))")
        r = subprocess.run([sys.executable, "-B", "-c", code, str(SRC), str(cfg)], capture_output=True, timeout=120)
        self.assertEqual(r.returncode, 9, r.stderr[-500:])
        self.assertEqual(am_missions(self._am, mid), 1, "applied once before the crash")
        self.sec = self.make()  # clean restart: row still pending -> re-applied idempotently
        self.assertEqual(am_missions(self._am, mid), 1, "no duplicate after re-apply")
        self.assertEqual({r["state"] for r in self.sec.store.query("SELECT state FROM memory_outbox")}, {"done"})

    def test_invalid_status_from_component_is_permanent_not_retried_forever(self):
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', ?, 'pending', 'x')",
                       (json.dumps({"mission_id": "AQ-M28-X", "status": "NOT-A-STATUS"}),))
        self.assertEqual(self.sec.memory.replay_outbox()["failed"], 1)
        self.assertEqual(self.sec.store.query("SELECT error FROM memory_outbox")[-1]["error"], "permanent:ValueError")

    def test_corrupt_stored_arguments_are_dead_letter(self):
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', '{not json', 'pending', 'x')")
        self.assertEqual(self.sec.memory.replay_outbox()["failed"], 1)
        self.assertEqual(self.sec.store.query("SELECT error FROM memory_outbox")[-1]["error"], "permanent:JSONDecodeError")

    def test_clock_moved_backwards_does_not_starve_retries(self):
        mid = "AQ-M28-R2-CLOCK"
        p = hold_exclusive(am_db(self._am), 25)  # run 2 used 3 s < Agent-Memory timeout=10 s (harness error)
        try:
            self.sec.missions.create(mid, "clock", "operator")
            self.sec.memory.replay_outbox()
        finally:
            p.wait(30)
        real = time.time()
        self.sec.memory.clock = lambda: real - 86400  # wall clock stepped back one day (NTP / manual)
        self.assertTrue(self.sec.memory.due(), "a backoff can never be longer than the cap")
        self.assertEqual(self.sec.memory.replay_outbox(force=False)["replayed"], 1)

    def test_secretary_db_locked_by_other_process_during_replay(self):
        mod, self.sec.memory.mod = self.sec.memory.mod, None
        self.sec.missions.create("AQ-M28-R2-OWNDB", "own db", "operator")
        self.sec.memory.mod = mod
        p = hold_exclusive(self.tmp / "state" / "secretary.sqlite3", 8)
        try:
            t0 = time.time()
            r = self.sec.memory.replay_outbox()  # must not raise
            self.assertLess(time.time() - t0, 60)
        finally:
            p.wait(30)
        self.assertIsInstance(r, dict)
        states = {x["state"] for x in self.sec.store.query("SELECT state FROM memory_outbox")}
        self.assertTrue(states <= {"done", "pending"}, states)
        self.sec.memory.replay_outbox()
        self.assertEqual({x["state"] for x in self.sec.store.query("SELECT state FROM memory_outbox")}, {"done"})

    def test_requeue_only_moves_failed_rows(self):
        with self.sec.store.tx() as db:
            for st in ("done", "conflict", "pending"):
                db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', '{}', ?, 'x')", (st,))
        ids = [r["id"] for r in self.sec.store.query("SELECT id FROM memory_outbox")]
        self.assertEqual(self.sec.memory.requeue("operator", ids)["requeued"], [])
        self.assertEqual([r["state"] for r in self.sec.store.query("SELECT state FROM memory_outbox ORDER BY id")],
                         ["done", "conflict", "pending"])


class R2CorruptObjectHostileTargets(SecTestCase):
    def _target(self, r, name):
        return self.tmp / "remote" / "dest" / ("mock-" + r["sha256"][:24]) / name

    def _send(self, r):
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        return self.sec.transfers.process()[0]

    def test_directory_squatting_the_object_path(self):
        r = self.stored("AQ-M28-r2-dir.txt", "dir\n")
        t = self._target(r, "AQ-M28-r2-dir.txt")
        (t / "inner").mkdir(parents=True)
        self.assertEqual(self._send(r)["state"], "verified")
        self.assertEqual(t.read_bytes(), b"dir\n")

    def test_empty_and_oversized_corrupt_objects(self):
        for i, bad in enumerate((b"", b"Z" * 3_000_000)):
            r = self.stored(f"AQ-M28-r2-size{i}.txt", f"size {i}\n")
            t = self._target(r, f"AQ-M28-r2-size{i}.txt")
            t.parent.mkdir(parents=True)
            t.write_bytes(bad)
            self.assertEqual(self._send(r)["state"], "verified")
        self.assertEqual(len(list((self.tmp / "remote-quarantine").iterdir())), 2)

    def test_interrupted_final_rename_is_retried_not_accepted(self):
        import aqsec.archive as A
        r = self.stored("AQ-M28-r2-rename.txt", "rename\n")
        t = self._target(r, "AQ-M28-r2-rename.txt")
        t.parent.mkdir(parents=True)
        t.write_bytes(b"bad")
        real, calls = os.replace, {"n": 0}

        def flaky(a, b):
            calls["n"] += 1
            if calls["n"] == 2:  # 1st = quarantine move, 2nd = temp -> target
                raise OSError(5, "simulated interruption")
            return real(a, b)
        A.os.replace = flaky
        try:
            first = self._send(r)
        finally:
            A.os.replace = real
        self.assertNotEqual(first["state"], "verified")
        self.assertEqual(self.sec.transfers.list()[0]["state"], "retry", "an I/O error is a transient attempt failure")
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual([p.name for p in t.parent.iterdir() if p.name.endswith(".tmp")], [], "no temp litter")

    def test_read_only_destination_fails_cleanly(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root bypasses modes")
        r = self.stored("AQ-M28-r2-ro.txt", "ro\n")
        t = self._target(r, "AQ-M28-r2-ro.txt")
        t.parent.mkdir(parents=True)
        os.chmod(t.parent, 0o555)
        try:
            res = self._send(r)
            self.assertIn(res["state"], ("retry", "failed"))
            self.assertNotEqual(self.sec.transfers.list()[0]["state"], "in-progress", "no stuck in-progress row")
        finally:
            os.chmod(t.parent, 0o755)

    def test_requeue_invalid_transitions(self):
        r = self.stored("AQ-M28-r2-tr.txt", "tr\n")
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        tid = self.sec.transfers.list()[0]["id"]
        with self.assertRaises(ValueError):
            self.sec.transfers.requeue(tid, "operator")  # pending
        self.sec.transfers.process()
        with self.assertRaises(ValueError):
            self.sec.transfers.requeue(tid, "operator")  # verified
        with self.assertRaises(ValueError):
            self.sec.transfers.requeue(987654, "operator")


class R2AclPlanInjection(unittest.TestCase):
    def setUp(self):
        from aqsec import security
        self.S = security
        self.sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"

    def test_traversal_and_namespace_tricks_are_refused(self):
        for bad in ("C:\\AQ\\..\\Windows\\state", "C:\\AQ\\..\\..", "\\\\?\\C:\\Windows\\state",
                    "\\\\.\\C:\\state", "\\\\server\\share\\state", "C:state", "C:\\AQ\\state\\..",
                    "C:/Windows/state", "c:\\WINDOWS\\state", "C:\\Users\\Public", "C:\\Users\\Default\\x"):
            self.assertFalse(self.S.windows_acl_plan(bad, self.sid)["ok"], bad)

    def test_broad_or_malformed_sids_are_refused(self):
        for bad in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7", "S-1-5-32-546", "S-1-5-21-1&calc",
                    "*S-1-5-21-1-2-3-4", ""):
            self.assertFalse(self.S.windows_acl_plan("C:\\AQ\\state", self.sid, [bad])["ok"], bad)
            self.assertFalse(self.S.windows_acl_plan("C:\\AQ\\state", bad)["ok"], bad)

    def test_unicode_and_spaces_are_carried_verbatim_as_single_argv_items(self):
        sd = "C:\\Users\\ساسان\\AQ Secretary\\state"
        p = self.S.windows_acl_plan(sd, self.sid)
        self.assertTrue(p["ok"])
        self.assertIn(sd, p["steps"][2]["argv"])

    def test_sddl_parsers_never_raise_on_garbage(self):
        rnd = random.Random(20261205)
        alphabet = "D:SAIP();OICIIDNPFAWDBUAUSYBA0x123-1S"
        for _ in range(3000):
            s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60)))
            self.S.sddl_broad_access(s)
            self.S.sddl_allow_count(s)

    def test_whitespace_only_and_bom_tokens(self):
        d = Path(tempfile.mkdtemp())
        try:
            for data in (b"   \n", b"\xef\xbb\xbf\n", b"\n" * 40):
                (d / "operator.token").write_bytes(data)
                self.assertIsNotNone(self.S.secret_file_problem(d / "operator.token"), data)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
