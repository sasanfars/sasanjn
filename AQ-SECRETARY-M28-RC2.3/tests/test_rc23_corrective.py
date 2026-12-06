"""RC2.3 corrective regressions (D1 OC-RC2-001 ordering, D2 OC-RC2-002a/b + ACL rollback, D3a NB-1,
D3b missing archive, D4 ARENA-RC2-004a/b).

Every test encodes an invariant that RC2.2 violated (or a neighbouring invariant found while fixing it).
Platform note: Windows ACLs cannot be exercised on Linux; the D2 tests cover the SDDL classification,
plan and rollback LOGIC with injected readers/writers only. Real Windows execution is pending
independent acceptance (OpenCode). Nothing here contacts a network service; the uploader is the mock.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from helpers import SRC, SecTestCase

IS_WINDOWS = os.name == "nt"
ME = "S-1-5-21-4081384663-799713442-2120913903-1001"
OTHER_1005 = "S-1-5-21-4081384663-799713442-2120913903-1005"


class FakeAM:
    """In-memory Agent-Memory stand-in with the V1.4 call surface used by the mirror (call log kept)."""

    def __init__(self):
        self.missions, self.calls, self.hook = {}, [], None

    def get_mission(self, mission_id):
        m = self.missions.get(mission_id)
        return {"status": "NOT_FOUND"} if m is None else dict(m)

    def register_mission(self, mission_id, title, agent):
        self.calls.append(("register", mission_id))
        self.missions.setdefault(mission_id, {"title": title, "agent": agent, "status": "PENDING"})
        return {"status": "OK"}

    def update_mission(self, mission_id, status, evidence=""):
        self.calls.append(("update", mission_id, status))
        if self.hook:
            h, self.hook = self.hook, None
            h()
        self.missions[mission_id]["status"] = status
        return {"status": "OK"}

    def updates(self, mid):
        return [c[2] for c in self.calls if c[0] == "update" and c[1] == mid]


def _outbox(sec):
    return sec.store.query("SELECT id, op, args, state, error FROM memory_outbox ORDER BY id")


# =====================================================================================================
# D1 / OC-RC2-001
# =====================================================================================================
class MirrorOrdering(SecTestCase):
    MID = "AQ-M28-RC23-D1"

    def setUp(self):
        super().setUp()
        self.am = FakeAM()

    def _down(self):
        self.sec.memory.mod = None

    def _up(self):
        self.sec.memory.mod = self.am

    def test_stale_queued_snapshot_never_regresses_newer_state(self):
        """OC scenario: create queued while AM is unavailable, later transitions mirrored live, restart replay."""
        self._down()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self._up()
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        res = self.sec.memory.replay_outbox(force=True)  # what start-up does
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        self.assertEqual(res["replayed"], 1)
        self.assertEqual(res.get("superseded"), 1)
        row = _outbox(self.sec)[0]
        self.assertEqual(row["state"], "done")
        self.assertTrue(row["error"].startswith("superseded:v1<=v3"), row["error"])
        self.assertNotIn("PENDING", self.am.updates(self.MID)[-1:])

    def test_review2_flapping_component_and_legitimate_backward_status(self):
        """Review 2: AM flaps down/up between transitions; running -> waiting-human -> running is a legitimate
        status 'regression' (IN_PROGRESS -> HOLD -> IN_PROGRESS) that must be mirrored, while each stale queued
        snapshot is superseded. Replay is repeated (duplicate delivery) and run after a restart."""
        self._down()
        self.sec.missions.create(self.MID, "ordering", "operator")                       # v1 queued
        self._up()
        self.sec.missions.transition(self.MID, "authorized", "operator")                 # v2 live
        self._down()
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")  # v3 queued
        self.sec.missions.transition(self.MID, "running", "opencode")                    # v4 queued
        self._up()
        self.sec.missions.transition(self.MID, "waiting-human", "opencode")              # v5 live: HOLD
        self.assertEqual(self.am.get_mission(self.MID)["status"], "HOLD")
        for _ in range(2):
            self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "HOLD", "queued v3/v4 must not undo HOLD (v5)")
        self.sec.missions.transition(self.MID, "running", "opencode")                    # v6 legitimate
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        self.sec.shutdown()
        self.sec = self.make()
        self.sec.memory.mod = self.am
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        ups = self.am.updates(self.MID)
        self.assertEqual(ups[ups.index("HOLD"):], ["HOLD", "IN_PROGRESS"], ups)
        self.assertEqual({r["state"] for r in _outbox(self.sec)}, {"done"})

    def test_snapshot_carries_version(self):
        self._down()
        self.sec.missions.create(self.MID, "ordering", "operator")
        row = _outbox(self.sec)[0]
        args = json.loads(row["args"])
        # RC2.2-compatible args (rollback drill B2): the version is stored beside the row, not inside it
        self.assertEqual(set(args), {"mission_id", "title", "agent", "state", "evidence"})
        self.assertEqual(self.sec.store.one("SELECT version FROM memory_outbox_mirror_version WHERE outbox_id=?",
                                            (row["id"],))["version"], 1)

    def test_duplicates_and_out_of_order_rows_converge_to_newest_with_one_effect(self):
        self._down()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        rows = _outbox(self.sec)
        self.assertEqual(len(rows), 3)
        # out of order + duplicate: re-insert the OLDEST snapshot after the newest one
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES (?,?,?,?)",
                       (rows[0]["op"], rows[0]["args"], "pending", "x"))
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES (?,?,?,?)",
                       (rows[2]["op"], rows[2]["args"], "pending", "x"))
        self._up()
        res = self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        self.assertEqual(self.am.updates(self.MID), ["IN_PROGRESS"], "one effect for five queued snapshots")
        self.assertEqual((res["replayed"], res.get("superseded")), (5, 4))
        self.assertEqual({r["state"] for r in _outbox(self.sec)}, {"done"})
        # replay again: nothing pending, no further effect
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.updates(self.MID), ["IN_PROGRESS"])

    def test_legitimate_later_transitions_still_mirror(self):
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        self.sec.missions.transition(self.MID, "running", "opencode")
        self.sec.missions.transition(self.MID, "waiting-human", "opencode")
        self.assertEqual(self.am.get_mission(self.MID)["status"], "HOLD")
        self.sec.missions.transition(self.MID, "running", "opencode")
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS",
                         "a legitimate move back to an 'earlier-looking' status is applied (no state ranking)")
        hw = self.sec.store.one("SELECT version, state FROM memory_mirror_hw WHERE mission_id=?", (self.MID,))
        self.assertEqual(hw, {"version": 6, "state": "running"})

    def test_restart_keeps_confirmed_version(self):
        self._down()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self._up()
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        self.sec.shutdown()
        self.sec = self.make()  # no Agent-Memory configured: the row must stay pending, hw must persist
        self.assertEqual(self.sec.store.one("SELECT version FROM memory_mirror_hw WHERE mission_id=?",
                                            (self.MID,))["version"], 3)
        self._up()
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")

    def test_concurrent_transition_during_apply_is_reapplied(self):
        """Another process commits a newer version while this process writes an older one."""
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.sec.missions.transition(self.MID, "authorized", "operator")
        store = self.sec.store

        def other_process_commits_newer():
            with store.tx() as db:  # simulates a second Secretary process whose own mirror is not done yet
                db.execute("UPDATE missions SET state='waiting-human', version=version+1 WHERE mission_id=?",
                           (self.MID,))
        self._down()
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")  # queued (v3)
        self._up()
        self.am.hook = other_process_commits_newer  # fires inside the replay's Agent-Memory write of v3
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.updates(self.MID)[-2:], ["IN_PROGRESS", "HOLD"], "v3 written, then v4 re-applied")
        self.assertEqual(self.am.get_mission(self.MID)["status"], "HOLD")
        self.assertEqual(self.sec.store.one("SELECT version FROM memory_mirror_hw WHERE mission_id=?",
                                            (self.MID,))["version"], 4)

    def test_crash_after_effect_before_confirmation_is_idempotent(self):
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        real = self.sec.memory._set_hw
        with mock.patch.object(self.sec.memory, "_set_hw",
                               side_effect=sqlite3.OperationalError("database is locked")):
            self.sec.missions.transition(self.MID, "authorized", "operator")
        rows = [r for r in _outbox(self.sec) if r["state"] == "pending"]
        self.assertEqual(len(rows), 1, "unconfirmed effect is queued, not lost")
        self.sec.memory._set_hw = real
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "PENDING")
        self.assertEqual(self.sec.store.one("SELECT version FROM memory_mirror_hw WHERE mission_id=?",
                                            (self.MID,))["version"], 2)

    def test_threads_mirroring_concurrently_end_in_newest_state(self):
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        stale = {"mission_id": self.MID, "title": "ordering", "agent": "", "state": "created", "evidence": "",
                 "version": 1}
        errors = []

        def worker():
            try:
                for _ in range(20):
                    self.sec.memory._mirror_ordered(dict(stale))
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)
        ts = [threading.Thread(target=worker) for _ in range(4)]
        for t in ts:
            t.start()
        self.sec.missions.transition(self.MID, "running", "opencode")
        for t in ts:
            t.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")
        ups = self.am.updates(self.MID)
        self.assertNotIn("PENDING", ups[ups.index("IN_PROGRESS"):], ups)

    def test_conflict_is_still_never_overwritten(self):
        self.am.missions[self.MID] = {"title": "someone else", "agent": "x", "status": "BLOCKED"}
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.assertEqual(self.am.get_mission(self.MID)["status"], "BLOCKED")

    def test_pre_rc23_rows_without_version_apply_current_state(self):
        self._up()
        self.sec.missions.create(self.MID, "ordering", "operator")
        self.sec.missions.transition(self.MID, "authorized", "operator")
        self.sec.missions.transition(self.MID, "assigned", "operator", assignee="opencode")
        legacy = {"mission_id": self.MID, "title": "ordering", "agent": "", "state": "created", "evidence": ""}
        with self.sec.store.tx() as db:  # an RC2.2 row (no version) left over from the upgrade
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES (?,?,?,?)",
                       ("secretary.mirror_mission", json.dumps(legacy), "pending", "x"))
        self.sec.memory.replay_outbox(force=True)
        self.assertEqual(self.am.get_mission(self.MID)["status"], "IN_PROGRESS")


# =====================================================================================================
# D2 / OC-RC2-002a/b and ACL rollback (logic only on Linux)
# =====================================================================================================
B_BACKUP_TOKEN = ("D:AI(A;ID;0x1301bf;;;AU)(A;ID;0x1200a9;;;S-1-5-21-4081384663-799713442-2120913903-1005)"
                  "(A;ID;0x1200a9;;;S-1-5-21-4081384663-799713442-2120913903-1002)(A;ID;FA;;;SY)(A;ID;FA;;;BA)"
                  f"(A;ID;FA;;;{ME})")
B_AFTER_APPLY = f"D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;{ME})"


class AclAllowList(unittest.TestCase):
    def test_local_account_sid_is_not_private(self):
        from aqsec.winacl import sddl_untrusted_access
        sddl = f"D:AI(A;;FR;;;S-1-5-113)(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{ME})"
        self.assertEqual(sddl_untrusted_access(sddl, [ME]), ["S-1-5-113:FR"])

    def test_unknown_principals_are_findings_without_any_name_list(self):
        from aqsec.winacl import sddl_untrusted_access
        for sid in ("S-1-5-114", "S-1-15-2-1", "S-1-5-21-9-9-9-1234", "S-1-5-80-1-2-3-4-5", "S-1-5-32-555"):
            self.assertEqual(sddl_untrusted_access(f"D:(A;;0x1;;;{sid})(A;;FA;;;{ME})", [ME]), [f"{sid}:0x1"])

    def test_opencode_backup_dacl_reports_every_other_principal(self):
        from aqsec.security import key_file_exposure
        found = key_file_exposure(Path(__file__), windows=True, sddl_reader=lambda p: B_BACKUP_TOKEN, trusted_sids=[ME])
        self.assertEqual(found, ["AU:0x1301bf", f"{OTHER_1005}:0x1200a9",
                                 "S-1-5-21-4081384663-799713442-2120913903-1002:0x1200a9"])
        self.assertEqual(key_file_exposure(Path(__file__), windows=True, sddl_reader=lambda p: B_AFTER_APPLY,
                                           trusted_sids=[ME]), [])

    def test_owner_rights_creator_owner_deny_and_trusted_extra(self):
        from aqsec.winacl import sddl_untrusted_access
        self.assertEqual(sddl_untrusted_access(f"O:{ME}D:(A;;FA;;;OW)", [ME]), [])
        self.assertEqual(sddl_untrusted_access("O:S-1-5-21-9-9-9-500D:(A;;FA;;;OW)", [ME]), ["OW:FA(owner-untrusted)"])
        self.assertEqual(sddl_untrusted_access("D:(A;;FA;;;OW)", [ME]), ["OW:FA(owner-unverified)"])
        self.assertEqual(sddl_untrusted_access("D:(A;OICIIO;FA;;;CO)", [ME], include_inherit_only=True), [])
        self.assertEqual(sddl_untrusted_access("D:(D;;FA;;;WD)(A;;FA;;;SY)", [ME]), [])
        svc = "S-1-5-80-111-222-333-444-555"
        self.assertEqual(sddl_untrusted_access(f"D:(A;;FA;;;{svc})", [ME, svc]), [])
        self.assertEqual(sddl_untrusted_access("D:NO_ACCESS_CONTROL", [ME]), ["null-dacl(everyone-full-access)"])
        self.assertEqual(sddl_untrusted_access("", [ME]), ["no-dacl-information"])
        self.assertEqual(sddl_untrusted_access("D:(A;;FA)", [ME]), ["unparseable-ace:A;;FA"])

    def test_unknown_running_account_fails_closed(self):
        from aqsec.security import key_file_exposure
        with mock.patch("aqsec.winacl.trusted_key_sids", return_value=None):
            self.assertEqual(key_file_exposure(Path(__file__), windows=True, sddl_reader=lambda p: B_AFTER_APPLY),
                             ["acl-unverifiable:current-account-sid-unknown"])

    def test_configured_trusted_sids(self):
        from aqsec import winacl
        with mock.patch.object(winacl, "windows_current_user_sid", return_value=ME), \
                mock.patch.object(winacl.os, "name", "nt"):
            self.assertEqual(winacl.trusted_key_sids({"security": {"trusted_key_sids": [OTHER_1005, "Users", ""]}}),
                             [ME, OTHER_1005])


class SddlOwnerPrefix(unittest.TestCase):
    """windows_dacl_sddl() returns "O:<owner>D:<dacl>" in RC2.3. Owner aliases that end in "D" (ED, DD, RD, CD)
    must not be mistaken for the start of the DACL by any parser."""

    ME = "S-1-5-21-1-2-3-1001"

    def test_parsers_with_owner_prefix(self):
        from aqsec.security import sddl_allow_count, sddl_broad_access
        from aqsec.winacl import norm_sid, sddl_aces, sddl_dacl_flags, sddl_owner, sddl_untrusted_access
        for owner in ("ED", "DD", "RD", "CD", "BA", self.ME, "S-1-5-21-9-9-9-500"):
            for group in ("", "G:SY", "G:DD"):
                locked = f"O:{owner}{group}D:PAI"
                broad = f"O:{owner}{group}D:PAI(A;;FA;;;SY)(A;;FR;;;S-1-5-113)(A;;FA;;;{self.ME})"
                with self.subTest(owner=owner, group=group):
                    self.assertEqual(sddl_owner(broad), norm_sid(owner))
                    self.assertEqual(sddl_allow_count(locked), 0)
                    self.assertEqual(sddl_dacl_flags(locked), "PAI")
                    self.assertEqual(sddl_allow_count(broad), 3)
                    self.assertEqual(len(sddl_aces(broad)), 3)
                    self.assertEqual(sddl_untrusted_access(broad, [self.ME]), ["S-1-5-113:FR"])
                    self.assertEqual(sddl_broad_access(broad), ["S-1-5-113:FR"])


class AclPlanRC23(unittest.TestCase):
    STATE = "C:\\Aquorimera-Lab\\AQ\\state"

    def test_explicit_broad_parent_ace_is_removed_by_step3(self):
        from aqsec.security import windows_acl_plan
        current = f"D:AI(A;OICI;0x1301bf;;;AU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{ME})"
        p = windows_acl_plan(self.STATE, ME, stamp="t", current_sddl=current)
        self.assertTrue(p["ok"], p)
        step3 = p["steps"][2]["argv"]
        self.assertIn("/remove:g", step3)
        self.assertEqual(step3[step3.index("/remove:g") + 1:], ["*S-1-5-11"])
        self.assertNotIn("/T", step3)
        self.assertEqual(p["steps"][2]["removes_explicit"], ["S-1-5-11"])

    def test_explicit_local_account_and_other_user_aces_are_removed(self):
        from aqsec.security import windows_acl_plan
        current = (f"D:(A;OICI;FR;;;S-1-5-113)(A;OICI;FR;;;{OTHER_1005})(A;OICI;FA;;;{ME})(D;;FA;;;S-1-5-7)"
                   "(A;OICIID;FA;;;SY)")
        p = windows_acl_plan(self.STATE, ME, stamp="t", current_sddl=current)
        self.assertEqual(p["steps"][2]["removes_explicit"], ["S-1-5-113", OTHER_1005])

    def test_untranslatable_alias_refuses(self):
        from aqsec.security import windows_acl_plan
        p = windows_acl_plan(self.STATE, ME, stamp="t", current_sddl="D:(A;OICI;FA;;;DU)")
        self.assertFalse(p["ok"])
        self.assertIn("cannot be translated", p["refusal"])

    def test_no_dash_I_and_rollback_commands(self):
        from aqsec.security import windows_acl_plan
        p = windows_acl_plan(self.STATE, ME, stamp="t", current_sddl="D:AI(A;OICIID;FA;;;SY)",
                             install_root="C:\\Aquorimera-Lab\\AQ")
        every = json.dumps(p)
        self.assertNotIn('"-I"', every, "python -I drops the cwd from sys.path (OC step 5 exit 1)")
        self.assertEqual(p["steps"][4]["argv"][:5], ["python", "-E", "-B", "-m", "aqsec"])
        self.assertEqual(p["steps"][4]["cwd"], "C:\\Aquorimera-Lab\\AQ")
        self.assertEqual(p["rollback_decide"]["argv"][7:9], ["keys", "acl-rollback"])
        self.assertEqual(p["rollback_native"]["argv"][7:9], ["keys", "acl-restore"])
        self.assertEqual(p["rollback_verify"]["argv"][7:9], ["keys", "acl-verify"])
        self.assertEqual(p["rollback"][0]["argv"], ["icacls", self.STATE, "/reset", "/T", "/C"])
        self.assertTrue(all("ADMINISTRATORS ONLY" in r["purpose"] for r in p["rollback"] if "/restore" in r["argv"]))

    def test_docs_and_cli_hint_have_no_dash_I(self):
        for rel in ("aqsec/cli.py", "aqsec/security.py", "docs/WINDOWS-INSTALL.md"):
            text = (SRC / rel).read_text(encoding="utf-8")
            self.assertNotIn("python -I -B -m aqsec", text, rel)


def _icacls_save_bytes(pairs) -> bytes:
    return ("\r\n".join(x for pair in pairs for x in pair) + "\r\n").encode("utf-16-le")


class AclRollback(unittest.TestCase):
    STATE = "C:\\lab\\apply\\state"

    def _b(self):
        path = Path(__file__).resolve().parents[3] / "inputs/opencode-rc22-acceptance/x/" \
            "AQ-M28-RC2.2-WINDOWS-ACCEPTANCE-EVIDENCE/records/acl-backup-format.json"
        if not path.is_file():
            self.skipTest("OpenCode RC2.2 Windows evidence not available in this checkout")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        get = lambda suffix: next(v for k, v in data.items() if k.endswith(suffix))  # noqa: E731
        return get("state-dir.txt"), get("children.txt")

    def test_parse_real_opencode_backup_and_choose_privilege_free_reset(self):
        from aqsec import winacl
        d, c = self._b()
        dir_e = winacl.parse_icacls_save(d.encode("utf-16-le"))
        ch_e = winacl.parse_icacls_save(("\ufeff" + c).encode("utf-16-le"))
        self.assertEqual(len(dir_e) + len(ch_e), 12, "the 12 objects that differed after icacls /restore (1300)")
        plan = winacl.rollback_plan(self.STATE, dir_e, ch_e)
        self.assertEqual(plan["method"], "reset-to-inherited")
        self.assertEqual(plan["argv"], ["icacls", self.STATE, "/reset", "/T", "/C"])
        self.assertIn("none", plan["privilege_required"])

    def test_scope_guard(self):
        from aqsec import winacl
        for bad in ("..\\x", "C:\\Windows\\x", "\\\\srv\\s\\x", "..\\..\\Users"):
            with self.assertRaises(ValueError, msg=bad):
                winacl.restore_targets(self.STATE, [], [(bad, "D:AI")])
        with self.assertRaises(ValueError):
            winacl.restore_targets(self.STATE, [("other", "D:AI")], [])
        with self.assertRaises(ValueError):
            winacl.parse_icacls_save(_icacls_save_bytes([("a", "D:AI")])[:-4] + "\r\nb\r\n".encode("utf-16-le"))

    def test_native_restore_writes_explicit_only_and_verifies_every_object(self):
        from aqsec import winacl
        dir_e = [("state", f"D:PAI(A;OICI;FA;;;{ME})(A;OICI;FR;;;S-1-5-11)")]
        ch_e = [("operator.token", f"D:AI(A;;FR;;;{OTHER_1005})(A;ID;FA;;;{ME})"), ("inbox", "D:AI(A;OICIID;FA;;;SY)")]
        targets = winacl.restore_targets(self.STATE, dir_e, ch_e)
        self.assertEqual([t["path"] for t in targets][0], self.STATE, "parent first")
        plan = winacl.rollback_plan(self.STATE, dir_e, ch_e)
        self.assertEqual(plan["method"], "native-dacl-restore")
        fs = {}

        def writer(path, sddl, protected):
            fs[path] = (sddl, protected)

        def reader(path):  # simulated Windows: once the explicit part is restored, the object reads as backed up
            return next(t for t in targets if t["path"] == path)["sddl"] if path in fs else "D:PAI"
        res = winacl.native_restore(targets, writer, reader)
        self.assertTrue(res["exact"], res)
        self.assertEqual(fs[self.STATE], (f"D:P(A;OICI;FA;;;{ME})(A;OICI;FR;;;S-1-5-11)", True))
        self.assertEqual(fs[self.STATE + "\\operator.token"], (f"D:(A;;FR;;;{OTHER_1005})", False))
        self.assertEqual(fs[self.STATE + "\\inbox"], ("D:", False))

        def bad_writer(path, sddl, protected):
            if path.endswith("inbox"):
                raise OSError(5, "denied")
            writer(path, sddl, protected)
        res = winacl.native_restore(targets, bad_writer, lambda p: "D:PAI")
        self.assertFalse(res["exact"])
        self.assertEqual(len(res["errors"]), 1)
        self.assertEqual(res["different_objects"], 3)

    def test_links_are_refused(self):
        from aqsec import winacl
        targets = winacl.restore_targets(self.STATE, [], [("x", "D:AI")])
        res = winacl.native_restore(targets, lambda *a: None, lambda p: "D:AI", is_link=lambda p: True)
        self.assertEqual(res["errors"][0]["error"], "reparse-point-refused")

    @unittest.skipIf(IS_WINDOWS, "non-Windows refusal")
    def test_cli_rollback_refuses_off_windows(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "c.json"
            cfg.write_text(json.dumps({"state_dir": str(Path(td) / "state")}))
            p = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec", "--config", str(cfg), "keys", "acl-rollback",
                                "--dir-backup", "a", "--children-backup", "b"], cwd=SRC, capture_output=True, text=True,
                               timeout=60)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("Windows only", p.stdout)

    def test_dash_E_module_invocation_from_install_dir_works(self):
        """The corrected step-5 form runs (the RC2.2 -I form exits 1: 'No module named aqsec')."""
        p = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec", "version"], cwd=SRC, capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        p2 = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec.cli", "version"], cwd=SRC, capture_output=True,
                            text=True, timeout=60)
        self.assertEqual(p2.returncode, 0, p2.stderr)


# =====================================================================================================
# D3a / NB-1 - content-addressed objects: existence is not integrity
# =====================================================================================================
class QuarantineIntegrity(SecTestCase):
    DATA = b"MZ synthetic quarantine payload\n"

    def _dest(self):
        sha = hashlib.sha256(self.DATA).hexdigest()
        return sha, self.sec.archive.quarantine_dir / sha / "evidence.exe"

    def _check_index(self, sha):
        row = self.sec.store.one("SELECT sha256, store_path FROM archive_items WHERE sha256=?", (sha,))
        self.assertEqual(hashlib.sha256(Path(row["store_path"]).read_bytes()).hexdigest(), row["sha256"])

    def _preserved(self):
        d = self.sec.archive.quarantine_dir / ".integrity-preserved"
        return sorted(d.iterdir()) if d.exists() else []

    def test_corrupt_existing_object_is_preserved_and_replaced(self):
        sha, dest = self._dest()
        dest.parent.mkdir(parents=True)
        dest.write_bytes(b"stale different bytes")
        r = self.sec.archive.ingest(self.file("evidence.exe", self.DATA))
        self.assertEqual((r["status"], r["sha256"]), ("quarantined", sha))
        self._check_index(sha)
        kept = self._preserved()
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].read_bytes(), b"stale different bytes")
        ev = self.sec.store.query("SELECT kind FROM security_events WHERE kind='quarantine-object-mismatch'")
        self.assertEqual(len(ev), 1)
        rec = self.sec.store.query("SELECT action FROM recovery_events WHERE kind='quarantine-object-mismatch'")
        self.assertEqual(rec, [{"action": "preserve-and-replace"}])

    def test_partial_object_from_interrupted_write_is_replaced(self):
        sha, dest = self._dest()
        dest.parent.mkdir(parents=True)
        dest.write_bytes(self.DATA[:7])
        self.sec.archive.ingest(self.file("evidence.exe", self.DATA))
        self._check_index(sha)
        self.assertEqual(self._preserved()[0].read_bytes(), self.DATA[:7])

    def test_identical_object_is_reused_without_rewrite(self):
        sha, dest = self._dest()
        dest.parent.mkdir(parents=True)
        dest.write_bytes(self.DATA)
        ino = os.stat(dest).st_ino
        self.sec.archive.ingest(self.file("evidence.exe", self.DATA))
        self.assertEqual(os.stat(dest).st_ino, ino)
        self.assertEqual(self._preserved(), [])

    @unittest.skipIf(IS_WINDOWS, "symlink creation needs privileges on Windows")
    def test_symlink_destination_is_not_followed(self):
        sha, dest = self._dest()
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"do not touch")
        dest.parent.mkdir(parents=True)
        os.symlink(outside, dest)
        self.sec.archive.ingest(self.file("evidence.exe", self.DATA))
        self.assertEqual(outside.read_bytes(), b"do not touch")
        self.assertFalse(dest.is_symlink())
        self._check_index(sha)
        self.assertTrue(self._preserved()[0].is_symlink(), "the link itself is preserved as evidence")

    def test_preserved_objects_are_not_ingested_or_exported(self):
        sha, dest = self._dest()
        dest.parent.mkdir(parents=True)
        dest.write_bytes(b"stale")
        self.sec.archive.ingest(self.file("evidence.exe", self.DATA))
        before = self.sec.store.one("SELECT COUNT(*) n FROM archive_items")["n"]
        self.sec.archive.scan_inbox()
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM archive_items")["n"], before)


class AtomicWrites(SecTestCase):
    def test_interrupted_copy_leaves_no_final_name_and_no_temp(self):
        from aqsec import util
        src = self.file("a.bin", b"x" * 1000)
        dst = self.tmp / "out" / "a.bin"
        with mock.patch.object(util.os, "fsync", side_effect=OSError(28, "No space left")):
            with self.assertRaises(OSError):
                util.copy_exclusive(src, dst, 0o444)
        self.assertFalse(os.path.lexists(dst))
        self.assertEqual(list(dst.parent.iterdir()), [])

    def test_changed_source_never_reaches_destination(self):
        from aqsec import util
        src = self.file("a.bin", b"new bytes")
        dst = self.tmp / "out" / "a.bin"
        with self.assertRaises(util.SourceChangedError):
            util.copy_exclusive(src, dst, 0o444, expected_sha256="0" * 64)
        self.assertFalse(os.path.lexists(dst))
        self.assertEqual(list(dst.parent.iterdir()), [])

    def test_write_exclusive_still_refuses_existing(self):
        from aqsec import util
        p = self.tmp / "k"
        util.write_exclusive(p, b"one")
        with self.assertRaises(FileExistsError):
            util.write_exclusive(p, b"two")
        self.assertEqual(p.read_bytes(), b"one")
        self.assertEqual(sorted(x.name for x in self.tmp.iterdir() if x.name.endswith(".tmp")), [])

    def test_interrupted_token_write_never_leaves_empty_token(self):
        from aqsec import util
        from aqsec.server import ensure_operator_token
        with mock.patch.object(util.os, "fsync", side_effect=OSError(5, "I/O error")):
            with self.assertRaises(OSError):
                ensure_operator_token(self.sec.state_dir)
        self.assertFalse((self.sec.state_dir / "operator.token").exists())
        self.assertGreaterEqual(len(ensure_operator_token(self.sec.state_dir)), 32)

    def test_outbox_package_refuses_tampered_store_copy(self):
        r = self.stored("pkg.txt", "package bytes")
        os.chmod(r["store_path"], 0o644)
        Path(r["store_path"]).write_text("tampered")
        with self.assertRaises(RuntimeError):
            self.sec.archive.prepare_outbox("AQ-M28-PKG", [r["sha256"]])
        pkg = self.sec.archive.outbox / "AQ-M28-PKG" / "pkg-001"
        self.assertFalse((pkg / "pkg.txt").exists(), "wrong bytes never receive the package name")


# =====================================================================================================
# D3b - local store missing / unreadable: durable failure states, never silent, queue not blocked
# =====================================================================================================
class TransferLocalFailures(SecTestCase):
    def _transfer(self, name="t.txt", data="transfer bytes"):
        r = self.stored(name, data)
        t = self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        return r, t

    def test_missing_store_fails_durably_with_recovery_and_requeue(self):
        r, t = self._transfer()
        Path(r["store_path"]).rename(self.tmp / "aside")
        out = self.sec.transfers.process()
        self.assertEqual(out[0]["state"], "failed")
        row = self.sec.store.one("SELECT state, error, attempts FROM transfers WHERE id=?", (t["id"],))
        self.assertEqual(row, {"state": "failed", "error": "local store missing", "attempts": 1})
        rec = self.sec.store.query("SELECT kind, action FROM recovery_events WHERE kind='local-store-unavailable'")
        self.assertEqual(rec, [{"kind": "local-store-unavailable", "action": "mark-failed"}])
        (self.tmp / "aside").rename(r["store_path"])  # operator restores the object
        self.sec.transfers.requeue(t["id"], "operator")
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")

    def test_missing_index_row_path_is_failure_not_typeerror(self):
        r, t = self._transfer()
        with self.sec.store.tx() as db:
            db.execute("UPDATE archive_items SET store_path=NULL WHERE sha256=?", (r["sha256"],))
        self.assertEqual(self.sec.transfers.process()[0]["state"], "failed")

    def test_unreadable_store_is_transient_then_bounded(self):
        r, t = self._transfer()
        with mock.patch("aqsec.archive.hash_file", side_effect=PermissionError(13, "sharing violation")):
            first = self.sec.transfers.process()[0]
            self.assertEqual((first["state"], first["attempts"]), ("retry", 1))
            for _ in range(10):
                self.sec.transfers.process()
        row = self.sec.store.one("SELECT state, attempts, error FROM transfers WHERE id=?", (t["id"],))
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["attempts"], int(self.sec.cfg["transfers"]["max_attempts"]))
        self.assertIn("PermissionError", row["error"])

    def test_unexpected_error_before_upload_retries_and_after_start_is_unknown(self):
        r, t = self._transfer()
        with mock.patch("aqsec.archive.hash_file", side_effect=RuntimeError("boom")):
            self.assertEqual(self.sec.transfers.process()[0]["state"], "retry")
        with mock.patch.object(self.sec.transfers.uploader, "upload", side_effect=RuntimeError("boom")):
            res = self.sec.transfers.process()[0]
        self.assertEqual(res["state"], "unknown", "outcome after the upload started is unknown -> readback-first")
        self.assertNotEqual(self.sec.store.one("SELECT state FROM transfers WHERE id=?", (t["id"],))["state"],
                            "verified")

    def test_one_broken_row_does_not_block_the_queue(self):
        r1, t1 = self._transfer("a.txt", "aaa")
        r2, t2 = self._transfer("b.txt", "bbb")
        Path(r1["store_path"]).rename(self.tmp / "aside")
        states = {o["id"]: o["state"] for o in self.sec.transfers.process()}
        self.assertEqual(states, {t1["id"]: "failed", t2["id"]: "verified"})

    def test_retry_state_survives_restart(self):
        r, t = self._transfer()
        with mock.patch("aqsec.archive.hash_file", side_effect=PermissionError(13, "x")):
            self.sec.transfers.process()
        self.sec.shutdown()
        self.sec = self.make()
        row = self.sec.store.one("SELECT state, attempts FROM transfers WHERE id=?", (t["id"],))
        self.assertEqual(row, {"state": "retry", "attempts": 1})
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")


# =====================================================================================================
# D4 / ARENA-RC2-004a/b - authentication material format
# =====================================================================================================
GOOD = b"Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDEFG"


class TokenFormat(unittest.TestCase):
    def test_matrix(self):
        from aqsec.security import text_secret_problem as p
        cases = {
            b"\x00" * 32: "malformed(control-characters)",
            b"\xef\xbb\xbf" + GOOD: "malformed(byte-order-mark)",
            b"\xff\xfe" + GOOD: "malformed(byte-order-mark)",
            GOOD[:32] + b"\n" + GOOD[:32]: "malformed(multiple-lines)",
            GOOD + b"\n\n": "malformed(multiple-lines)",
            b"\xff" * 43: "malformed(invalid-utf8)",
            "é".encode() * 32: "malformed(non-ascii)",
            b" " + GOOD: "malformed(surrounding-whitespace)",
            GOOD + b"\t": "malformed(control-characters)",
            GOOD + b" ": "malformed(surrounding-whitespace)",
            GOOD[:20] + b"\x07" + GOOD[20:]: "malformed(control-characters)",
            b"": "empty-or-truncated(0<32)",
            b"   ": "empty-or-truncated(0<32)",
            GOOD[:31]: "empty-or-truncated(31<32)",
            b"A" * 513: "malformed(too-long)",
            GOOD[:40] + b"+/=": "malformed(alphabet)",
        }
        for data, want in cases.items():
            self.assertEqual(p(data), want, data[:12])
        for ok in (GOOD, GOOD + b"\n", GOOD + b"\r\n"):
            self.assertIsNone(p(ok))

    def test_review2_edges(self):
        from aqsec.security import header_token_ok, text_secret_problem as p
        self.assertEqual(p(GOOD + b"\r"), "malformed(multiple-lines)")          # lone CR (old Mac line end)
        self.assertEqual(p(GOOD + b"\r\r\n"), "malformed(multiple-lines)")
        self.assertEqual(p(b"\n"), "empty-or-truncated(0<32)")
        self.assertEqual(p(b"\r\n"), "empty-or-truncated(0<32)")
        self.assertIsNone(p(b"A" * 512))
        self.assertEqual(p(b"\xfe\xff" + GOOD), "malformed(byte-order-mark)")   # UTF-16 BE BOM
        self.assertEqual(p(GOOD.decode().encode("utf-16-le")), "malformed(control-characters)")
        self.assertEqual(p("\u0410".encode() + GOOD[1:]), "malformed(non-ascii)")  # Cyrillic look-alike
        self.assertFalse(header_token_ok(GOOD.decode() + "\x00"))
        self.assertFalse(header_token_ok(GOOD.decode() + "\n"))

    def test_generated_tokens_are_valid(self):
        import secrets
        from aqsec.security import text_secret_problem
        for _ in range(200):
            self.assertIsNone(text_secret_problem(secrets.token_urlsafe(32).encode()))

    def test_header_check(self):
        from aqsec.security import header_token_ok
        self.assertTrue(header_token_ok(GOOD.decode()))
        for bad in ("\x00" * 32, "é" * 32, " " + GOOD.decode(), GOOD.decode()[:31], None, b"x" * 40):
            self.assertFalse(header_token_ok(bad))

    def test_master_key(self):
        import secrets
        from aqsec.security import master_key_problem
        self.assertIsNone(master_key_problem(secrets.token_bytes(32)))
        self.assertEqual(master_key_problem(b"\x00" * 32), "malformed(degenerate)")
        self.assertEqual(master_key_problem(b""), "empty-or-truncated(0<32)")
        self.assertEqual(master_key_problem(secrets.token_bytes(33)), "malformed(length)")

    def test_messages_never_contain_material(self):
        from aqsec.security import SecretFormatError, load_text_secret
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "operator.token"
            secret = "SeCrEtMaTeRiAl" * 4
            p.write_bytes(secret.encode() + b"\n" + secret.encode())
            with self.assertRaises(SecretFormatError) as cm:
                load_text_secret(p)
            self.assertNotIn("SeCrEt", str(cm.exception))


class ServeWithMalformedMaterial(SecTestCase):
    """Linux adaptation of OC's D4 repro: files are chmod 0600 first, so the ONLY reason to refuse is the format
    (RC2.2 on Linux refused these only incidentally, via the POSIX mode check)."""

    def _serve(self):
        from aqsec.server import serve
        box, ev = {}, threading.Event()

        def ready(h):
            box["server"] = h
            ev.set()

        def run():
            try:
                serve(self.sec, "127.0.0.1", 0, 3600, ready)
            except Exception as exc:
                box["error"], box["message"] = type(exc).__name__, str(exc)
                ev.set()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.assertTrue(ev.wait(20))
        return box, t

    def _write(self, name, data):
        p = self.sec.state_dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            os.chmod(p, 0o600)
            p.unlink()
        p.write_bytes(data)
        os.chmod(p, 0o600)

    def test_malformed_operator_tokens_refuse_to_serve(self):
        for data in (b"\x00" * 32, b"\xef\xbb\xbf" + b"A" * 43, b"A" * 32 + b"\n" + b"B" * 32, b"\xff" * 43):
            self._write("operator.token", data)
            box, t = self._serve()
            if "server" in box:
                box["server"].shutdown()
                t.join(10)
            self.assertNotIn("server", box, data[:6])
            self.assertEqual(box["error"], "KeyPrivacyError")
            self.assertIn("malformed", box["message"])
            self.assertNotIn("posix-mode", box["message"], "refused for the format, not the file mode")

    def test_malformed_browser_key_refuses_to_serve(self):
        self._write("browser-pairing.key", b"\x00" * 40)
        box, _ = self._serve()
        self.assertEqual(box.get("error"), "KeyPrivacyError")

    def test_legitimate_token_works_and_bad_headers_get_401(self):
        self._write("operator.token", GOOD + b"\r\n")  # CRLF from an editor is tolerated
        box, t = self._serve()
        self.assertIn("server", box, box)
        h = box["server"]
        try:
            def get(tok):
                c = http.client.HTTPConnection("127.0.0.1", h.server_address[1], timeout=10)
                c.putrequest("GET", "/api/state")
                if tok is not None:
                    c.putheader("X-AQ-Token", tok)
                c.endheaders()
                r = c.getresponse()
                r.read()
                c.close()
                return r.status
            self.assertEqual(get(GOOD.decode()), 200)
            self.assertEqual(get(GOOD.decode() + "\r\n".strip()), 200)
            # (leading/trailing OWS is removed by the HTTP layer itself - the OC 'leading-space' false positive)
            for bad in (b"\xe9" * 45, GOOD.decode()[:-1], "x", GOOD.decode()[:20] + "+" + GOOD.decode()[21:]):
                self.assertEqual(get(bad), 401, bad)
        finally:
            h.shutdown()
            t.join(10)

    def test_degenerate_master_key_fails_closed_with_clear_cli_exit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state"
            (state / "remote").mkdir(parents=True)
            mk = state / "remote" / "master.key"
            mk.write_bytes(b"\x00" * 32)
            os.chmod(mk, 0o600)
            cfg = Path(td) / "c.json"
            cfg.write_text(json.dumps({"state_dir": str(state)}))
            p = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec", "--config", str(cfg), "health"], cwd=SRC,
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 5, p.stderr[-500:])
            self.assertIn("key material is malformed", p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            k = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec", "--config", str(cfg), "keys", "check"],
                               cwd=SRC, capture_output=True, text=True, timeout=120)
            self.assertEqual(k.returncode, 5)
            self.assertIn("malformed(degenerate)", k.stdout)

    def test_cli_serve_exit_3_for_malformed_token(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state"
            state.mkdir()
            tok = state / "operator.token"
            tok.write_bytes(b"\x00" * 32)
            os.chmod(tok, 0o600)
            cfg = Path(td) / "c.json"
            cfg.write_text(json.dumps({"state_dir": str(state)}))
            p = subprocess.run([sys.executable, "-E", "-B", "-m", "aqsec", "--config", str(cfg), "serve", "--port", "0"],
                               cwd=SRC, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 3, p.stderr[-500:])
            self.assertIn("malformed", p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
