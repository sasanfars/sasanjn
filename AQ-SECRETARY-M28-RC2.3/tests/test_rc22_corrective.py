"""RC2.2 corrective regressions (OC-RC2-001 / -002 / -003, ARENA-RC2-004).

Every test here encodes one invariant that RC2.1 violated. They are designed to FAIL against
the frozen RC2.1 tree and PASS against RC2.2 (the before/after run is recorded in the evidence).
Platform note: Windows ACLs cannot be exercised on Linux; the D2 tests cover the pure SDDL /
plan logic only. Real execution of the ACL plan is pending independent Windows acceptance.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from helpers import SRC, SecTestCase

IS_WINDOWS = os.name == "nt"


class LockingAM:
    """Agent-Memory stand-in whose writes go through a REAL SQLite database.

    A second connection holding BEGIN EXCLUSIVE produces the genuine
    `sqlite3.OperationalError: database is locked` that OpenCode observed (OC-RC2-001)."""

    def __init__(self, db: Path):
        self.db = str(db)
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE IF NOT EXISTS missions (id TEXT PRIMARY KEY, title TEXT, agent TEXT, status TEXT)")
        con.commit()
        con.close()
        self.calls = 0

    def _con(self):
        return sqlite3.connect(self.db, timeout=0)

    def get_mission(self, mission_id):
        con = self._con()
        try:
            row = con.execute("SELECT title, status FROM missions WHERE id=?", (mission_id,)).fetchone()
        finally:
            con.close()
        return {"status": "NOT_FOUND"} if not row else {"title": row[0], "status": row[1]}

    def register_mission(self, mission_id, title, agent):
        self.calls += 1
        con = self._con()
        try:
            con.execute("INSERT INTO missions VALUES (?,?,?,?)", (mission_id, title, agent, "PENDING"))
            con.commit()
        finally:
            con.close()
        return {"status": "OK"}

    def update_mission(self, mission_id, status, evidence=""):
        self.calls += 1
        con = self._con()
        try:
            con.execute("UPDATE missions SET status=? WHERE id=?", (status, mission_id))
            con.commit()
        finally:
            con.close()
        return {"status": "OK"}

    def count(self, mission_id):
        con = sqlite3.connect(self.db)
        try:
            return con.execute("SELECT COUNT(*) FROM missions WHERE id=?", (mission_id,)).fetchone()[0]
        finally:
            con.close()


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _outbox(sec):
    return sec.store.query("SELECT id, op, state, error FROM memory_outbox ORDER BY id")


class DurableMemoryReplay(SecTestCase):
    """D1 / OC-RC2-001."""

    def setUp(self):
        super().setUp()
        self.am = LockingAM(self.tmp / "am.sqlite3")
        self.clock = Clock()
        self.sec.memory.clock = self.clock
        self.notes = []
        self.sec.memory.notify = lambda kind, text, mid=None: self.notes.append((kind, text))

    def _queue_mission_while_down(self, mid="AQ-M28-RC22-D1"):
        self.sec.memory.mod = None  # disconnected -> durable outbox row
        self.sec.missions.create(mid, "durable", "operator")
        self.sec.memory.mod = self.am
        rows = [r for r in _outbox(self.sec) if r["state"] == "pending"]
        self.assertTrue(rows)
        return mid

    def _locked(self):
        con = sqlite3.connect(self.am.db, isolation_level=None)
        con.execute("BEGIN EXCLUSIVE")
        return con

    def test_real_exclusive_lock_keeps_row_pending_and_mission_arrives_later(self):
        mid = self._queue_mission_while_down()
        con = self._locked()
        try:
            res = self.sec.memory.replay_outbox()
        finally:
            con.rollback()
            con.close()
        self.assertEqual(res["replayed"], 0)
        self.assertGreaterEqual(res["retry"], 1)
        self.assertEqual([r["state"] for r in _outbox(self.sec)], ["pending"],
                         "a transient lock must never strand the row in 'failed'")
        self.assertIn("transient:OperationalError", _outbox(self.sec)[0]["error"])
        retry = self.sec.store.one("SELECT attempts, next_epoch FROM memory_outbox_retry")
        self.assertEqual(retry["attempts"], 1)
        self.assertGreater(retry["next_epoch"], self.clock.t)
        res = self.sec.memory.replay_outbox()
        self.assertEqual(res["replayed"], 1)
        self.assertEqual(self.am.count(mid), 1)
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM memory_outbox_retry")["n"], 0)

    def test_backoff_is_respected_by_tick_and_tick_replays_when_due(self):
        mid = self._queue_mission_while_down()
        con = self._locked()
        try:
            self.sec.memory.replay_outbox()
        finally:
            con.rollback()
            con.close()
        self.assertFalse(self.sec.memory.due(), "row must wait for its backoff")
        self.assertTrue(self.sec.memory.replay_outbox(force=False).get("gated"), "component gate (R3-F1)")
        self.clock.t += 3600
        self.assertTrue(self.sec.memory.due())
        self.sec.tick()
        self.assertEqual([r["state"] for r in _outbox(self.sec)], ["done"])
        self.assertEqual(self.am.count(mid), 1)

    def test_pass_stops_at_first_transient_and_component_gate_bounds_tick_work(self):  # Review 3, R3-F1
        for i in range(3):
            self._queue_mission_while_down(f"AQ-M28-RC22-G{i}")
        con = self._locked()
        try:
            res = self.sec.memory.replay_outbox()
        finally:
            con.rollback()
            con.close()
        self.assertEqual((res["retry"], res["deferred_after_transient"]), (1, 2), res)
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM memory_outbox_retry")["n"], 1,
                         "untried rows spend no attempts")
        self.assertFalse(self.sec.memory.due(), "component gate: no tick work while backing off")
        self.assertTrue(self.sec.memory.replay_outbox(force=False).get("gated"))
        self.clock.t += 3600
        self.assertTrue(self.sec.memory.due())
        self.assertEqual(self.sec.memory.replay_outbox(force=False)["replayed"], 3)
        self.assertEqual(self.sec.memory._gate_until, 0.0)

    def test_tick_replay_is_bounded_per_pass(self):  # Review 3, R3-F1
        self.sec.memory.mod = self.am
        with self.sec.store.tx() as db:
            for i in range(5):
                db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('get_mission', ?, 'pending', 'x')",
                           (json.dumps({"mission_id": f"AQ-M28-L{i}"}),))
        r = self.sec.memory.replay_outbox(force=False, limit=2)
        self.assertEqual((r["replayed"], r["deferred"]), (2, 3))
        self.assertEqual(self.sec.memory.replay_outbox(force=False, limit=2)["replayed"], 2)
        self.assertEqual(self.sec.memory.replay_outbox(force=False, limit=2)["replayed"], 1)

    def test_backoff_is_bounded(self):
        from aqsec.memory import RETRY_CAP_SECONDS, retry_delay
        self.assertEqual(retry_delay(1), 5.0)
        self.assertEqual(retry_delay(2), 10.0)
        self.assertEqual(retry_delay(50), RETRY_CAP_SECONDS)
        self.assertEqual(retry_delay(10_000), RETRY_CAP_SECONDS)  # no overflow

    def test_clock_stepped_back_does_not_starve_a_retry(self):  # Review 2, R2-F4
        self._queue_mission_while_down()
        con = self._locked()
        try:
            self.sec.memory.replay_outbox()
        finally:
            con.rollback()
            con.close()
        self.clock.t -= 86400  # wall clock stepped back one day
        self.assertTrue(self.sec.memory.due())
        self.assertEqual(self.sec.memory.replay_outbox(force=False)["replayed"], 1)

    def test_repeated_failures_notify_once_and_never_become_terminal(self):
        from aqsec.memory import STUCK_ATTEMPTS
        self._queue_mission_while_down()
        con = self._locked()
        try:
            for _ in range(STUCK_ATTEMPTS + 3):
                self.sec.memory.replay_outbox()
        finally:
            con.rollback()
            con.close()
        self.assertEqual([r["state"] for r in _outbox(self.sec)], ["pending"])
        self.assertEqual(self.sec.store.one("SELECT attempts FROM memory_outbox_retry")["attempts"], STUCK_ATTEMPTS + 3)
        self.assertEqual(len([n for n in self.notes if "still failing" in n[1]]), 1)

    def test_permanent_error_is_dead_letter_and_operator_requeue_replays_once(self):
        self.sec.memory.mod = self.am
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', ?, 'pending', 'x')",
                       (json.dumps({"mission_id": "AQ-M28-X", "bogus_argument": 1}),))
        res = self.sec.memory.replay_outbox()
        self.assertEqual(res["failed"], 1)
        row = _outbox(self.sec)[-1]
        self.assertEqual((row["state"], row["error"]), ("failed", "permanent:TypeError"))
        self.assertEqual(len([n for n in self.notes if "dead letter" in n[1]]), 1)
        self.assertEqual(self.sec.memory.status()["outbox_failed"], 1)
        # after the operator fixes the cause, requeue -> pending -> replayed once
        with self.sec.store.tx() as db:
            db.execute("UPDATE memory_outbox SET args=? WHERE id=?",
                       (json.dumps({"mission_id": "AQ-M28-X", "status": "DONE"}), row["id"]))
        self.assertEqual(self.sec.memory.requeue("operator", [row["id"]])["requeued"], [row["id"]])
        self.assertEqual(self.sec.memory.requeue("operator", [row["id"]])["requeued"], [], "requeue is idempotent")
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 1)
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM audit WHERE action='memory.outbox.requeue'")["n"], 2)

    def test_unknown_operation_is_rejected_not_executed(self):
        self.sec.memory.mod = self.am
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('__class__', '{}', 'pending', 'x')")
        self.assertEqual(self.sec.memory.replay_outbox()["failed"], 1)
        self.assertEqual(_outbox(self.sec)[-1]["error"], "permanent:AttributeError")

    def test_rc21_stranded_rows_are_recovered_at_startup_idempotently(self):
        with self.sec.store.tx() as db:
            for err in ("OperationalError", "OSError", "ValueError"):  # what RC2.1 wrote for every replay error
                db.execute("INSERT INTO memory_outbox (op, args, state, error, at) VALUES (?, ?, 'failed', ?, 'x')",
                           ("update_mission", json.dumps({"mission_id": "AQ-M28-X", "status": "DONE"}), err))
        self.sec.shutdown()
        self.sec = self.make()  # restart: _startup() runs recover_stranded() + replay
        rep = self.sec.recovery_report["memory_outbox_stranded"]
        self.assertEqual(len(rep["requeued"]), 2)
        self.assertEqual(len(rep["relabelled_permanent"]), 1)
        states = {r["error"]: r["state"] for r in _outbox(self.sec)}
        self.assertEqual(states.get("permanent:ValueError"), "failed")
        self.assertEqual(self.sec.memory.recover_stranded(), {"requeued": [], "relabelled_permanent": []})
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM recovery_events WHERE kind='memory-outbox-stranded'")["n"], 1)

    def test_replay_is_single_flight(self):
        self._queue_mission_while_down()
        self.assertTrue(self.sec.memory._replay_lock.acquire(blocking=False))
        try:
            self.assertTrue(self.sec.memory.replay_outbox().get("busy"))
        finally:
            self.sec.memory._replay_lock.release()
        self.assertEqual([r["state"] for r in _outbox(self.sec)], ["pending"])

    def test_concurrent_replays_apply_each_row_once(self):
        mid = self._queue_mission_while_down()
        results, barrier = [], threading.Barrier(4)

        def run():
            barrier.wait()
            results.append(self.sec.memory.replay_outbox())
        ts = [threading.Thread(target=run) for _ in range(4)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        self.assertEqual(sum(r.get("replayed", 0) for r in results), 1)
        self.assertEqual(self.am.count(mid), 1)
        self.assertEqual(self.am.calls, 2, "exactly one mirror (register + update), no duplicate application")

    def test_own_database_failure_during_replay_never_raises_and_keeps_row(self):
        self._queue_mission_while_down()
        orig = self.sec.memory._record

        def broken(*a, **k):
            raise sqlite3.OperationalError("database is locked")
        self.sec.memory._record = broken
        try:
            res = self.sec.memory.replay_outbox()
        finally:
            self.sec.memory._record = orig
        self.assertEqual(res["deferred"], 1)
        self.assertEqual([r["state"] for r in _outbox(self.sec)], ["pending"])
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 1)  # idempotent re-apply

    def test_done_rows_are_never_replayed_again(self):
        self._queue_mission_while_down()
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 1)
        calls = self.am.calls
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 0)
        self.assertEqual(self.am.calls, calls)


class CorruptRemoteRecovery(SecTestCase):
    """D3 / OC-RC2-003 (shipped local mock uploader only - not evidence for real Drive/GitHub)."""

    def _remote_file(self, r, name):
        return self.tmp / "remote" / "dest" / ("mock-" + r["sha256"][:24]) / name

    def test_preexisting_corrupt_remote_is_quarantined_and_replaced(self):
        name = "AQ-M28-corrupt-remote.txt"
        r = self.stored(name, "integrity matters\n")
        target = self._remote_file(r, name)
        target.parent.mkdir(parents=True)
        target.write_bytes(b"CORRUPT REMOTE OBJECT")
        os.chmod(target, 0o444)
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(target.read_bytes(), b"integrity matters\n")
        q = list((self.tmp / "remote-quarantine").iterdir())
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0].read_bytes(), b"CORRUPT REMOTE OBJECT", "evidence of the bad object is kept")
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM audit WHERE action='transfer.remote_replaced'")["n"], 1)
        ev = self.sec.store.one("SELECT * FROM recovery_events WHERE kind='remote-object-mismatch'")
        self.assertEqual(ev["action"], "quarantine-and-replace")

    def test_one_shot_corruption_in_transit_recovers_on_retry(self):
        r = self.stored("AQ-M28-transit.txt", "transit\n")
        self.sec.transfers.uploader.corrupt_next = 1
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        first = self.sec.transfers.process()[0]
        self.assertEqual((first["state"], first["error"]), ("retry", "readback mismatch"))
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(len(list((self.tmp / "remote-quarantine").iterdir())), 1)

    def test_identical_existing_object_is_not_rewritten_or_duplicated(self):
        name = "AQ-M28-same.txt"
        r = self.stored(name, "same\n")
        target = self._remote_file(r, name)
        target.parent.mkdir(parents=True)
        target.write_bytes(b"same\n")
        ino = target.stat().st_ino
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(target.stat().st_ino, ino)
        self.assertFalse((self.tmp / "remote-quarantine").exists())
        self.assertEqual(len(list(target.parent.iterdir())), 1)

    def test_symlinked_remote_object_is_never_followed(self):
        name = "AQ-M28-link.txt"
        r = self.stored(name, "link\n")
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"do not touch")
        target = self._remote_file(r, name)
        target.parent.mkdir(parents=True)
        try:
            target.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(outside.read_bytes(), b"do not touch")
        self.assertFalse(target.is_symlink())

    def test_interrupted_write_temp_file_is_not_treated_as_the_object(self):
        name = "AQ-M28-tmp.txt"
        r = self.stored(name, "tmp\n")
        d = self._remote_file(r, name).parent
        d.mkdir(parents=True)
        (d / f".{name}.abcdef.tmp").write_bytes(b"tmp\n")  # crash between temp write and rename
        self.assertIsNone(self.sec.transfers.uploader.find_by_sha256(r["sha256"], "dest"))

    def test_io_error_during_object_write_is_a_failed_attempt_not_a_crash(self):  # Review 2, R2-F1
        import aqsec.archive as A
        name = "AQ-M28-io.txt"
        r = self.stored(name, "io\n")
        target = self._remote_file(r, name)
        target.parent.mkdir(parents=True)
        target.write_bytes(b"bad")
        real, calls = os.replace, {"n": 0}

        def flaky(a, b):
            calls["n"] += 1
            if calls["n"] == 2:  # quarantine move succeeds, temp -> target is interrupted
                raise OSError(5, "simulated interruption")
            return real(a, b)
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        A.os.replace = flaky
        try:
            res = self.sec.transfers.process()[0]
        finally:
            A.os.replace = real
        self.assertEqual((res["state"], res["error"]), ("retry", "remote write error: OSError"))
        self.assertEqual(self.sec.transfers.list()[0]["state"], "retry")
        self.assertEqual([p.name for p in target.parent.iterdir() if p.name.endswith(".tmp")], [])
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(target.read_bytes(), b"io\n")

    def test_persistent_corruption_still_fails_and_is_never_silently_accepted(self):
        r = self.stored("AQ-M28-persistent.txt", "persistent\n")
        self.sec.transfers.uploader.corrupt_next = 99
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        states = [self.sec.transfers.process()[0]["state"] for _ in range(5)]
        self.assertNotIn("verified", states)
        self.assertEqual(states[-1], "failed")
        self.assertIn("readback mismatch", self.sec.transfers.list()[0]["error"])

    def test_failed_transfer_operator_requeue(self):
        r = self.stored("AQ-M28-requeue.txt", "requeue\n")
        self.sec.transfers.uploader.corrupt_next = 5
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        for _ in range(5):
            self.sec.transfers.process()
        tid = self.sec.transfers.list()[0]["id"]
        self.assertEqual(self.sec.transfers.list()[0]["state"], "failed")
        with self.assertRaises(PermissionError):
            self.sec.transfers.requeue(tid, "unknown-agent")
        t = self.sec.transfers.requeue(tid, "operator")
        self.assertEqual((t["state"], t["attempts"]), ("retry", 0))
        with self.assertRaises(ValueError):
            self.sec.transfers.requeue(tid, "operator")  # only from 'failed'
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM audit WHERE action='transfer.requeue'")["n"], 1)

    def test_local_tamper_failure_is_not_requeueable(self):
        r = self.stored()
        os.chmod(r["store_path"], 0o644)
        with open(r["store_path"], "a") as f:
            f.write("x")
        self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.sec.transfers.process()
        with self.assertRaises(ValueError):
            self.sec.transfers.requeue(self.sec.transfers.list()[0]["id"], "operator")

    def test_manual_manifest_is_verified_not_trusted_by_existence(self):
        sec = self.make({"transfers": {"uploader": "manual"}})
        try:
            r = sec.archive.ingest(self.file("AQ-M28-man.txt", "manual\n"))
            mdir = self.tmp / "state/outbox/manual-uploads"
            mdir.mkdir(parents=True, exist_ok=True)
            bad = mdir / f"{r['sha256'][:16]}-AQ-M28-man.txt.upload.json"
            bad.write_text('{"sha256": "0000"}')
            sec.transfers.request(r["sha256"], "manual", "dest", "operator")
            sec.transfers.process()
            self.assertEqual(json.loads(bad.read_text())["sha256"], r["sha256"])
        finally:
            sec.shutdown()


class WindowsAclRemediation(SecTestCase):
    """D2 / OC-RC2-002 - pure logic (no Windows here); execution pending Windows acceptance."""

    OC_BEFORE = "D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)"
    OC_LOCKED = "D:PAI"
    OC_REPAIRED = "D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;S-1-5-21-4081384663-799713442-2120913903-1001)"

    def test_empty_protected_dacl_is_reported_as_lockout(self):
        from aqsec.security import key_file_exposure, sddl_allow_count
        key = self.sec.state_dir / "browser-pairing.key"
        self.assertEqual(sddl_allow_count(self.OC_LOCKED), 0)
        me = ["S-1-5-21-4081384663-799713442-2120913903-1001"]  # RC2.3: allow-list needs the running account
        self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=lambda p: self.OC_LOCKED, trusted_sids=me),
                         ["empty-dacl(no-account-can-open)"])
        self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=lambda p: self.OC_REPAIRED,
                                           trusted_sids=me), [])
        self.assertEqual(sddl_allow_count("D:PAI(A;OICIIO;FA;;;BA)"), 0, "inherit-only grants nothing to the file")

    def test_directory_check_sees_inheritable_broad_aces(self):
        from aqsec.security import sddl_broad_access
        d = "D:AI(A;OICIIO;0x1301bf;;;AU)(A;;FA;;;SY)"
        self.assertEqual(sddl_broad_access(d), [])
        self.assertEqual(sddl_broad_access(d, include_inherit_only=True), ["AU:0x1301bf"])

    def test_remediation_text_never_combines_inheritance_removal_with_recursion(self):
        from aqsec.security import key_privacy_remediation
        text = key_privacy_remediation("C:\\AQ\\state", windows=True)
        self.assertNotIn("/grant:r", text, "no ready-to-paste recursive icacls command any more")
        self.assertNotIn("icacls \"", text)
        self.assertIn("Never combine icacls /inheritance:r with /T", text)
        self.assertIn("keys acl-plan", text)

    def test_plan_is_scoped_ordered_and_reversible(self):
        from aqsec.security import windows_acl_plan
        sid = "S-1-5-21-4081384663-799713442-2120913903-1001"
        p = windows_acl_plan("C:\\Aquorimera-Lab\\AQ\\state", sid, stamp="20261205-000000")
        self.assertTrue(p["ok"])
        self.assertFalse(p["executed"])
        argvs = [s["argv"] for s in p["steps"] if s["argv"]]
        self.assertEqual([a[0] for a in argvs[:4]], ["icacls"] * 4)
        self.assertIn("/save", argvs[0])
        self.assertIn("/save", argvs[1])
        inh = argvs[2]
        self.assertEqual(inh[1], "C:\\Aquorimera-Lab\\AQ\\state")
        self.assertIn("/inheritance:r", inh)
        self.assertNotIn("/T", inh, "OC-RC2-002: never /inheritance:r with /T")
        self.assertIn(f"*{sid}:(OI)(CI)F", inh)
        self.assertIn("*S-1-5-18:(OI)(CI)F", inh)
        self.assertEqual(argvs[3][1:3], ["C:\\Aquorimera-Lab\\AQ\\state\\*", "/reset"])
        for a in argvs[:4]:  # every command stays inside the state directory or writes its backup beside it
            self.assertTrue(any(x.startswith("C:\\Aquorimera-Lab\\AQ\\") for x in a[1:]))
        self.assertTrue(all("/restore" in r["argv"] or "/reset" in r["argv"] for r in p["rollback"]))
        self.assertTrue(all(not any(x.startswith("BU") or x.startswith("*S-1-5-11") for x in a) for a in argvs))
        self.assertIn("PENDING", p["windows_verification"])

    def test_plan_refuses_unsafe_scopes_and_bad_identities(self):
        from aqsec.security import windows_acl_plan
        sid = "S-1-5-21-1-2-3-1001"
        for bad in ("C:\\", "C:\\Windows\\Temp\\state", "C:\\Program Files\\AQ\\state", "C:\\Users",
                    "C:\\Users\\sasan", "relative\\state", "\\\\server\\share"):
            self.assertFalse(windows_acl_plan(bad, sid)["ok"], bad)
        self.assertFalse(windows_acl_plan("C:\\AQ\\state", None)["ok"])
        self.assertFalse(windows_acl_plan("C:\\AQ\\state", "Users")["ok"])  # names are not accepted, SIDs only
        self.assertFalse(windows_acl_plan("C:\\AQ\\state", "S-1-5-21-1-2-3-1001); calc & ")["ok"])
        self.assertFalse(windows_acl_plan("C:\\AQ\\notstate", sid, has_marker=False)["ok"])
        self.assertTrue(windows_acl_plan("C:\\Users\\sasan\\AQ\\state", sid)["ok"])
        # Review 2, R2-F3: traversal, UNC, device namespaces and shared profiles
        for bad in ("C:\\AQ\\..\\Windows\\state", "C:\\AQ\\state\\..", "\\\\server\\share\\state",
                    "\\\\?\\C:\\Windows\\state", "\\\\.\\C:\\state", "C:\\Users\\Public\\state"):
            self.assertFalse(windows_acl_plan(bad, sid)["ok"], bad)
        # Review 2, R2-F2: broad well-known groups are never granted, even as an extra SID
        for broad in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4"):
            self.assertFalse(windows_acl_plan("C:\\AQ\\state", sid, [broad])["ok"], broad)
            self.assertFalse(windows_acl_plan("C:\\AQ\\state", broad)["ok"], broad)

    def test_sid_parsing_is_language_independent(self):
        from aqsec.security import parse_whoami_user_csv
        sid = "S-1-5-21-4081384663-799713442-2120913903-1001"
        for name in ("desktop-4459keo\\sasan", "دسکتاپ\\ساسان", "PC\\Benutzer"):
            self.assertEqual(parse_whoami_user_csv(f'"{name}","{sid}"\r\n'), sid)
        self.assertIsNone(parse_whoami_user_csv("ERROR: access denied"))

    def test_cli_keys_check_and_acl_plan(self):
        cfg = self.tmp / "cli.json"
        cfg.write_text(json.dumps({"state_dir": str(self.tmp / "cli-state")}), encoding="utf-8")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        run = lambda *a: subprocess.run([sys.executable, "-B", "-m", "aqsec", "--config", str(cfg), *a],
                                        cwd=SRC, env=env, capture_output=True, timeout=60)
        self.assertEqual(run("init").returncode, 0)
        p = run("keys", "check")
        out = json.loads(p.stdout)
        self.assertEqual((p.returncode, out["ok"], out["database"]["openable"]), (0, True, True), p.stdout)
        key = (self.tmp / "cli-state" / "browser-pairing.key").read_text().strip()
        self.assertNotIn(key, p.stdout.decode(), "key material is never printed")
        p = run("keys", "acl-plan", "--sid", "S-1-5-21-1-2-3-1001")
        plan = json.loads(p.stdout)
        if str(self.tmp).startswith("/"):  # POSIX path -> refused (not a drive path); still never executes
            self.assertFalse(plan["ok"])
            self.assertFalse(plan["executed"])
        else:  # pragma: no cover - Windows
            self.assertTrue(plan["ok"])

    @unittest.skipIf(IS_WINDOWS, "POSIX analog of an inaccessible database (chmod 000)")
    def test_unopenable_database_gives_diagnosis_not_traceback(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root bypasses file modes")
        cfg = self.tmp / "cli.json"
        cfg.write_text(json.dumps({"state_dir": str(self.tmp / "cli-state")}), encoding="utf-8")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        run = lambda *a: subprocess.run([sys.executable, "-B", "-m", "aqsec", "--config", str(cfg), *a],
                                        cwd=SRC, env=env, capture_output=True, timeout=60)
        self.assertEqual(run("init").returncode, 0)
        db = self.tmp / "cli-state" / "secretary.sqlite3"
        os.chmod(db, 0)
        try:
            p = run("health")
            self.assertEqual(p.returncode, 4, p.stderr)
            self.assertIn(b"state database cannot be opened", p.stderr)
            self.assertNotIn(b"Traceback", p.stderr)
            k = run("keys", "check")
            self.assertEqual(k.returncode, 5)
            self.assertFalse(json.loads(k.stdout)["database"]["openable"])
        finally:
            os.chmod(db, 0o600)


class EmptyKeyFailClosed(SecTestCase):
    """ARENA-RC2-004 (found during RC2.2 review of the key writers): an empty operator.token
    (crash between create and write) made RC2.1 accept requests without any token."""

    def test_serve_refuses_empty_operator_token(self):
        import http.client
        from aqsec.security import KeyPrivacyError
        from aqsec.server import serve
        tok = self.sec.state_dir / "operator.token"
        fd = os.open(tok, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # crash between create and write
        os.close(fd)
        ready, box = threading.Event(), {}

        def on_ready(h):
            box["httpd"] = h
            ready.set()

        def run():
            try:
                serve(self.sec, "127.0.0.1", 0, 3600, on_ready)
            except Exception as exc:  # noqa: BLE001 - recorded for the assertion below
                box["exc"] = exc
                ready.set()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.assertTrue(ready.wait(15))
        if "httpd" in box:  # RC2.1 behaviour: it serves - prove the fail-open, then stop it
            h = box["httpd"]
            c = http.client.HTTPConnection("127.0.0.1", h.server_address[1], timeout=10)
            c.request("GET", "/api/state", headers={"Host": f"127.0.0.1:{h.server_address[1]}"})
            status = c.getresponse().status
            c.close()
            h.shutdown()
            t.join(10)
            self.fail(f"server started with an EMPTY operator token; unauthenticated GET /api/state -> {status}")
        self.assertIsInstance(box.get("exc"), KeyPrivacyError)
        self.assertIn("empty or truncated", str(box["exc"]))

    def test_serve_refuses_truncated_master_key(self):
        from aqsec.security import KeyPrivacyError, secret_file_problem
        from aqsec.server import serve
        mk = self.sec.state_dir / "remote" / "master.key"
        if not mk.exists():
            mk.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(mk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, b"short")
            os.close(fd)
        else:
            os.chmod(mk, 0o600)
            mk.write_bytes(b"short")
        self.assertIsNotNone(secret_file_problem(mk))
        with self.assertRaises(KeyPrivacyError):
            serve(self.sec, host="127.0.0.1", port=0, tick_seconds=3600)

    def test_well_formed_keys_pass(self):
        from aqsec.security import key_paths, secret_file_problem
        from aqsec.server import ensure_operator_token
        ensure_operator_token(self.sec.state_dir)
        self.assertEqual([secret_file_problem(k) for k in key_paths(self.sec.state_dir)], [None, None, None])


class Rc22FindingsFile(SecTestCase):
    def test_findings_import_cleanly_and_reporter_cannot_self_verify(self):
        data = json.loads((SRC / "config/defects/RC2.2-findings.json").read_text(encoding="utf-8"))
        res = self.sec.defects.import_report(data, "operator", data["source"])
        self.assertEqual(res["rejected"], [])
        self.assertEqual(sorted(res["registered"]), ["ARENA-RC2-004", "OC-RC2-001", "OC-RC2-002", "OC-RC2-003",
                                                     "OC-RC2-004"])
        from aqsec.defects import DefectError
        for to in ("triaged", "reproduced", "root-caused", "fix-proposed"):
            self.sec.defects.update("OC-RC2-001", "operator", to, "rc2.2 test")
        with self.assertRaises(DefectError):
            self.sec.defects.update("OC-RC2-001", "operator", "fix-verified", "self")


class Rc22Routes(SecTestCase):
    def setUp(self):
        super().setUp()
        from aqsec.server import serve
        ready = threading.Event()
        self.httpd = None

        def on_ready(h):
            self.httpd = h
            ready.set()
        self.thread = threading.Thread(target=serve, args=(self.sec, "127.0.0.1", 0, 3600, on_ready), daemon=True)
        self.thread.start()
        self.assertTrue(ready.wait(10))
        self.port = self.httpd.server_address[1]
        self.token = (self.sec.state_dir / "operator.token").read_text().strip()

    def tearDown(self):
        self.httpd.shutdown()
        self.thread.join(10)
        super().tearDown()

    def req(self, method, path, body=None, token=True):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            h["X-AQ-Token"] = self.token
        if body is not None:
            h["Content-Type"] = "application/json"
        c.request(method, path, body=None if body is None else json.dumps(body), headers=h)
        r = c.getresponse()
        data = json.loads(r.read() or b"null")
        c.close()
        return r.status, data

    def test_outbox_view_and_requeue_routes(self):
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, error, at) VALUES ('x', '{\"secret_note\": 1}',"
                       " 'failed', 'permanent:TypeError', 'x')")
        self.assertEqual(self.req("GET", "/api/memory/outbox", token=False)[0], 401)
        st, view = self.req("GET", "/api/memory/outbox")
        self.assertEqual(st, 200)
        self.assertEqual(view["status"]["outbox_failed"], 1)
        rows = view["rows"]
        self.assertNotIn("args", rows[0], "stored arguments are not exposed")
        self.assertEqual(self.req("POST", "/api/memory/outbox/requeue", {"ids": "1"})[0], 400)
        self.assertEqual(self.req("POST", "/api/memory/outbox/requeue", {"ids": [True]})[0], 400)
        st, res = self.req("POST", "/api/memory/outbox/requeue", {"ids": [rows[0]["id"]]})
        self.assertEqual((st, res["requeued"]), (200, [rows[0]["id"]]))

    def test_both_ui_entries_declare_a_served_png_icon(self):  # OC-RC2-004 (S4) favicon correction
        import http.client
        import re
        for page in ("/", "/ui/mobile/index.html"):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            c.request("GET", page, headers={"Host": f"127.0.0.1:{self.port}"})
            html = c.getresponse().read().decode()
            c.close()
            m = re.search(r'<link rel="icon" type="image/png" href="([^"]+)">', html)
            self.assertIsNotNone(m, f"{page} declares no icon -> browsers fall back to /favicon.ico (404)")
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            c.request("GET", m.group(1), headers={"Host": f"127.0.0.1:{self.port}"})
            r = c.getresponse()
            body = r.read()
            c.close()
            self.assertEqual((r.status, r.getheader("Content-Type")), (200, "image/png"))
            self.assertTrue(body.startswith(b"\x89PNG"))
            self.assertTrue(m.group(1).startswith("/ui/"), "same-origin, allowed by img-src 'self'")

    def test_transfer_requeue_route_rejects_non_failed(self):
        self.assertEqual(self.req("POST", "/api/transfers/999/requeue", {})[0], 400)
        self.assertEqual(self.req("POST", "/api/transfers/abc/requeue", {})[0], 400)


if __name__ == "__main__":
    unittest.main()
