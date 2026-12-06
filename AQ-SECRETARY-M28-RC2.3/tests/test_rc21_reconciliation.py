"""RC2.1 regression tests for the OpenCode Windows reconciliation (AQ-M28-ARENA-RC2-RECONCILIATION-V1).

Section 1 ports OpenCode's eight requirement tests (recovery/validation/test_rc2_boundaries.py in
AQ-M28-RC1-WINDOWS-RECOVERY-REVIEW-V2.zip, sha256 4c04d2d8...d28f) unchanged in substance:
the fixtures use this suite's helpers; Windows uses a real directory junction (mklink /J),
POSIX uses the equivalent directory symlink. All 8 failed on RC1 0.28.0-rc1 AND on RC2 0.29.0-rc2
(logs/rc21/repro-*.log); they must pass on 0.29.0-rc2.1.

Section 2 adds Arena regression cases around each correction (no behaviour regressions, edge cases).
All data is synthetic; no network, provider, credential or protected path is touched.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path

from helpers import SRC, SecTestCase

from aqsec.qa import verify_sealed_run
from aqsec.security import KeyPrivacyError, key_file_exposure, key_privacy_report, sddl_broad_access

IS_WINDOWS = os.name == "nt"


def make_dir_link(test: unittest.TestCase, alias: Path, target: Path) -> None:
    """Windows: real junction (no privilege needed). POSIX: directory symlink analog."""
    target.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        p = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(target)], capture_output=True)
        test.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        test.addCleanup(lambda: os.path.lexists(alias) and os.rmdir(alias))
    else:
        os.symlink(target, alias, target_is_directory=True)


def seal_run(run: Path, files: dict[str, bytes], listed: list[str] | None = None, *, extra_lines: str = "",
             files_count: int | None = None) -> None:
    run.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        (run / rel).parent.mkdir(parents=True, exist_ok=True)
        (run / rel).write_bytes(data)
    names = sorted(files) if listed is None else listed
    raw = ("".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n" for n in names) + extra_lines).encode()
    (run / "SHA256SUMS.txt").write_bytes(raw)
    (run / "SEAL.json").write_text(json.dumps({"schema": "aq-qa-seal/1", "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                                               "files": len(names) if files_count is None else files_count,
                                               "run_id": run.name, "mission_id": "AQ-M28-SYNTHETIC"}), encoding="utf-8")


PASSED = json.dumps({"status": "PASSED", "exit_code": 0, "agent": {"claims_trusted": False}}).encode()


# ----------------------------------------------------------------------------------------------
# Section 1 - OpenCode requirement tests (W-MAJOR-01..08)
# ----------------------------------------------------------------------------------------------
class OpenCodeBoundaries(SecTestCase):
    def item(self):
        p = self.tmp / "payload.txt"
        p.write_text("synthetic boundary fixture", encoding="utf-8")
        return self.sec.archive.ingest(p)

    def test_external_approval_is_consumed(self):  # W-MAJOR-04
        item = self.item()
        t = self.sec.transfers.request(item["sha256"], "drive", "synthetic-destination", "operator")
        self.sec.approvals.decide(t["approval_id"], True, "operator")
        self.sec.transfers.process()
        ap = self.sec.approvals.get(t["approval_id"])
        self.assertEqual(ap["consumed"], 1, "verified transfer leaves its single-use approval reusable")

    def test_unknown_route_cannot_bypass_approval(self):  # W-MAJOR-05
        item = self.item()
        with self.assertRaises((ValueError, PermissionError)):
            self.sec.transfers.request(item["sha256"], "unexpected-external-route", "synthetic", "operator")
        self.assertEqual(self.sec.store.query("SELECT * FROM transfers"), [])

    def test_unknown_principal_cannot_request_transfer(self):  # W-MAJOR-06
        item = self.item()
        with self.assertRaises((ValueError, PermissionError)):
            self.sec.transfers.request(item["sha256"], "local-fs", "synthetic", "unknown-agent")

    def test_outside_inbox_ancestor_junction_is_rejected(self):  # W-MAJOR-02
        target = self.tmp / "synthetic-target"
        alias = self.tmp / "alias"
        make_dir_link(self, alias, target)
        (target / "proof.txt").write_text("synthetic target must not be read through alias", encoding="utf-8")
        result = self.sec.archive.ingest(alias / "proof.txt")
        self.assertEqual(result["status"], "quarantined")
        self.assertFalse(result.get("copied", False))
        self.assertFalse(list(self.sec.archive.vault.rglob("proof.txt")))

    def test_archive_destination_junction_refused(self):  # W-MAJOR-03
        target = self.tmp / "synthetic-protected-target"
        alias = self.tmp / "vault-alias"
        make_dir_link(self, alias, target)
        with self.assertRaises((ValueError, RuntimeError)):
            other = self.make({"archive": {"store": str(alias)}})
            other.shutdown()
        self.assertEqual(list(target.iterdir()), [], "nothing may be created through the junction")

    def test_unlisted_run_json_cannot_produce_verified_pass(self):  # W-MAJOR-01
        run = self.tmp / "untrusted-seal"
        seal_run(run, {"report.txt": b"synthetic report payload"})
        (run / "run.json").write_bytes(PASSED)
        result = self.sec.qa.import_run(run, "operator")
        self.assertNotEqual(result["verdict"], "PASS-VERIFIED")
        self.assertEqual(result["verdict"], "TAMPERED-OR-INCOMPLETE")

    def test_connected_memory_failure_is_durably_queued(self):  # W-MAJOR-07
        class BrokenMemory:
            def get_mission(self, mission_id):
                return {"status": "PENDING", "title": "synthetic mirror"}

            def update_mission(self, **kwargs):
                raise OSError("synthetic unavailable database")
        self.sec.memory.mod = BrokenMemory()
        self.sec.missions.create("AQ-M28-DURABLE", "synthetic mirror", "operator")
        pending = self.sec.store.one("SELECT COUNT(*) AS n FROM memory_outbox WHERE state='pending'")["n"]
        self.assertTrue(self.sec.missions.get("AQ-M28-DURABLE"))
        self.assertGreater(pending, 0, "connected component failure loses durable mirror operation")

    def test_zip_crc_failure_cannot_be_stored(self):  # W-MAJOR-08
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("report.txt", b"crc-synthetic-unique")
        raw = bytearray(buf.getvalue())
        raw[raw.index(b"crc-synthetic-unique")] ^= 1
        p = self.tmp / "bad-crc.zip"
        p.write_bytes(raw)
        result = self.sec.archive.ingest(p)
        self.assertEqual(result["status"], "quarantined")
        self.assertIn("zip-member-crc-or-payload-corrupt", result["reasons"])


# ----------------------------------------------------------------------------------------------
# Section 2 - Arena regression cases
# ----------------------------------------------------------------------------------------------
class QASealStrictness(SecTestCase):
    def test_fully_sealed_run_still_passes(self):
        run = self.tmp / "ok-run"
        seal_run(run, {"run.json": PASSED, "report.txt": b"r"})
        self.assertEqual(self.sec.qa.import_run(run, "operator")["verdict"], "PASS-VERIFIED")

    def test_workspace_dir_is_excluded_like_the_adapter(self):
        run = self.tmp / "ws-run"
        seal_run(run, {"run.json": PASSED})
        (run / "workspace").mkdir()
        (run / "workspace" / "scratch.txt").write_text("disposable workspace", encoding="utf-8")
        self.assertEqual(self.sec.qa.import_run(run, "operator")["verdict"], "PASS-VERIFIED")

    def test_extra_unlisted_file_rejected(self):
        run = self.tmp / "extra"
        seal_run(run, {"run.json": PASSED})
        (run / "injected.txt").write_text("x", encoding="utf-8")
        info = verify_sealed_run(run)
        self.assertFalse(info["sums_ok"])
        self.assertIn("injected.txt (unlisted)", info["mismatches"])

    def test_duplicate_manifest_entry_rejected(self):
        run = self.tmp / "dup"
        dup = f"{hashlib.sha256(PASSED).hexdigest()}  run.json\n"
        seal_run(run, {"run.json": PASSED}, extra_lines=dup, files_count=1)
        self.assertEqual(self.sec.qa.import_run(run, "operator")["verdict"], "TAMPERED-OR-INCOMPLETE")

    def test_escaping_and_malformed_entries_rejected(self):
        for i, line in enumerate([f"{'0' * 64}  ../outside.txt\n", f"{'0' * 64} run.json\n", "nothex  run.json\n"]):
            run = self.tmp / f"bad-{i}"
            seal_run(run, {"run.json": PASSED}, extra_lines=line)
            self.assertFalse(verify_sealed_run(run)["sums_ok"], line)

    def test_link_inside_run_dir_rejected(self):
        run = self.tmp / "linked"
        seal_run(run, {"run.json": PASSED})
        make_dir_link(self, run / "evidence-link", self.tmp / "elsewhere")
        info = verify_sealed_run(run)
        self.assertFalse(info["sums_ok"])
        self.assertTrue(any("link or reparse" in m for m in info["mismatches"]))

    def test_unsealed_error_json_cannot_drive_verdict(self):
        run = self.tmp / "err"
        seal_run(run, {"report.txt": b"r"})
        (run / "error.json").write_text(json.dumps({"status": "PASSED", "exit_code": 0}), encoding="utf-8")
        self.assertEqual(self.sec.qa.import_run(run, "operator")["verdict"], "TAMPERED-OR-INCOMPLETE")

    def test_seal_file_count_must_match(self):
        run = self.tmp / "count"
        seal_run(run, {"run.json": PASSED}, files_count=5)
        self.assertFalse(verify_sealed_run(run)["sums_ok"])


class ArchiveBoundaries(SecTestCase):
    def test_regular_outside_file_still_stored(self):
        self.assertEqual(self.sec.archive.ingest(self.file("plain.txt", "ok"))["status"], "stored")

    def test_inbox_scan_still_works(self):
        self.file("inbox-file.txt", "inbox data", where=self.sec.archive.inbox)
        self.sec.archive.scan_inbox()
        res = self.sec.archive.scan_inbox()
        self.assertEqual([r["status"] for r in res], ["stored"])

    def test_store_with_linked_ancestor_refused(self):
        make_dir_link(self, self.tmp / "parent-alias", self.tmp / "real-parent")
        with self.assertRaises(RuntimeError):
            self.make({"archive": {"quarantine": str(self.tmp / "parent-alias" / "q")}})
        self.assertFalse((self.tmp / "real-parent" / "q").exists())

    def test_valid_zip_still_stored(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.txt", b"alpha " * 50)
            z.writestr("dir/", b"")
            z.writestr("dir/b.txt", b"beta")
        r = self.sec.archive.ingest(self.file("good.zip", buf.getvalue()))
        self.assertEqual(r["status"], "stored", r)

    def test_deflated_member_corruption_quarantined(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.txt", os.urandom(4000))
        raw = bytearray(buf.getvalue())
        raw[60] ^= 0xFF  # inside the compressed payload of the first member
        r = self.sec.archive.ingest(self.file("bad-deflate.zip", bytes(raw)))
        self.assertEqual(r["status"], "quarantined")

    def test_encrypted_member_is_unverifiable(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("a.txt", b"pretend-encrypted")
        raw = bytearray(buf.getvalue())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):  # set general-purpose bit 0
            i = raw.index(sig)
            raw[i + off] |= 0x01
        r = self.sec.archive.ingest(self.file("enc.zip", bytes(raw)))
        self.assertEqual(r["status"], "quarantined")
        self.assertIn("zip-encrypted-member-unverifiable", r["reasons"])


class TransferBoundaries(SecTestCase):
    def test_local_route_unchanged_no_approval(self):
        r = self.stored()
        t = self.sec.transfers.request(r["sha256"], "local-fs", "dest", "operator")
        self.assertIsNone(t["approval_id"])
        self.assertEqual(self.sec.transfers.process()[0]["state"], "verified")

    def test_non_local_known_route_requires_approval(self):
        r = self.stored()
        t = self.sec.transfers.request(r["sha256"], "browser", "dest", "operator")
        self.assertEqual(t["state"], "awaiting-approval")
        self.assertEqual(self.sec.transfers.process(), [])

    def test_idempotent_request_creates_no_second_approval(self):
        r = self.stored()
        self.sec.transfers.request(r["sha256"], "drive", "dest", "operator")
        again = self.sec.transfers.request(r["sha256"], "drive", "dest", "operator")
        self.assertTrue(again["idempotent"])
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM approvals")["n"], 1)

    def test_approval_bound_to_transfer_parameters(self):
        r = self.stored()
        t = self.sec.transfers.request(r["sha256"], "drive", "dest-A", "operator")
        self.sec.approvals.decide(t["approval_id"], True, "operator")
        with self.sec.store.tx() as db:  # simulate a tampered/mismatched approval record
            db.execute("UPDATE transfers SET destination='dest-B' WHERE id=?", (t["id"],))
        self.assertEqual(self.sec.transfers.process(), [])
        row = self.sec.store.one("SELECT * FROM transfers WHERE id=?", (t["id"],))
        self.assertEqual(row["state"], "failed")
        self.assertIn("do not match", row["error"])
        self.assertEqual(self.sec.approvals.get(t["approval_id"])["consumed"], 0)

    def test_consumed_approval_cannot_authorize_another_transfer(self):
        r = self.stored()
        t1 = self.sec.transfers.request(r["sha256"], "drive", "dest-1", "operator")
        self.sec.approvals.decide(t1["approval_id"], True, "operator")
        self.sec.transfers.process()
        t2 = self.sec.transfers.request(r["sha256"], "drive", "dest-2", "operator")
        with self.sec.store.tx() as db:  # attempt to reuse approval 1 for transfer 2
            db.execute("UPDATE transfers SET approval_id=? WHERE id=?", (t1["approval_id"], t2["id"]))
        self.assertEqual(self.sec.transfers.process(), [])
        self.assertEqual(self.sec.store.one("SELECT state FROM transfers WHERE id=?", (t2["id"],))["state"], "failed")

    def test_agent_with_permission_may_request(self):
        r = self.stored()
        agents = [a for a, prof in self.sec.permissions.agent_profiles.items()
                  if self.sec.permissions.allowed(a, "transfer.request")]
        if not agents:
            self.skipTest("no agent profile grants transfer.request in this config")
        t = self.sec.transfers.request(r["sha256"], "local-fs", "dest", agents[0])
        self.assertEqual(t["state"], "pending")


class MemoryOutbox(SecTestCase):
    class FakeAM:
        def __init__(self, title="t", fail=False):
            self.missions = {"AQ-M28-X": {"status": "PENDING", "title": title}}
            self.fail, self.updates = fail, []

        def get_mission(self, mission_id):
            if self.fail:
                raise OSError("down")
            return self.missions.get(mission_id, {"status": "NOT_FOUND"})

        def register_mission(self, mission_id, title, agent):
            self.missions[mission_id] = {"status": "PENDING", "title": title}
            return {"status": "OK"}

        def update_mission(self, mission_id, status, evidence=""):
            self.updates.append((mission_id, status))
            return {"status": "OK"}

    def test_get_mission_failure_is_queued(self):
        self.sec.memory.mod = self.FakeAM(fail=True)
        self.sec.missions.create("AQ-M28-X", "t", "operator")
        rows = self.sec.store.query("SELECT * FROM memory_outbox WHERE state='pending'")
        self.assertEqual(rows[-1]["op"], "secretary.mirror_mission")
        self.assertIn("connected-failure:OSError", rows[-1]["error"])

    def test_replay_succeeds_after_recovery(self):
        am = self.FakeAM(fail=True)
        self.sec.memory.mod = am
        self.sec.missions.create("AQ-M28-X", "t", "operator")
        am.fail = False
        res = self.sec.memory.replay_outbox()
        self.assertGreaterEqual(res["replayed"], 1)
        self.assertEqual(res["failed"], 0)
        self.assertTrue(am.updates)

    def test_replay_conflict_never_overwrites_unrelated_mission(self):
        self.sec.memory.mod = None  # disconnected: queue
        self.sec.missions.create("AQ-M28-X", "secretary title", "operator")
        am = self.FakeAM(title="different mission owned by the hub")
        self.sec.memory.mod = am
        res = self.sec.memory.replay_outbox()
        self.assertGreaterEqual(res["conflicts"], 1)
        self.assertEqual(am.updates, [], "conflicting mission must not be updated")
        self.assertEqual(self.sec.store.query("SELECT state FROM memory_outbox")[-1]["state"], "conflict")

    def test_legacy_outbox_rows_still_replay(self):
        with self.sec.store.tx() as db:
            db.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', ?, 'pending', 'x')",
                       (json.dumps({"mission_id": "AQ-M28-X", "status": "DONE", "evidence": ""}),))
        am = self.FakeAM(title="t")
        self.sec.memory.mod = am
        self.assertEqual(self.sec.memory.replay_outbox()["replayed"], 1)
        self.assertEqual(am.updates, [("AQ-M28-X", "DONE")])


# OpenCode evidence (icacls, real BAT/PS1 installs): Users:(I)(RX), Authenticated Users:(I)(M)
# The same DACL expressed as SDDL (what GetNamedSecurityInfoW returns):
OPENCODE_INHERITED_SDDL = "D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)"
PRIVATE_SDDL = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1001)"


class KeyPrivacy(SecTestCase):
    def test_sddl_opencode_evidence_is_exposed(self):
        found = sddl_broad_access(OPENCODE_INHERITED_SDDL)
        self.assertEqual(found, ["BU:0x1200a9", "AU:0x1301bf"])

    def test_sddl_private_profile_acl_is_ok(self):
        self.assertEqual(sddl_broad_access(PRIVATE_SDDL), [])

    def test_sddl_edge_cases(self):
        self.assertEqual(sddl_broad_access("D:NO_ACCESS_CONTROL"), ["null-dacl(everyone-full-access)"])
        self.assertEqual(sddl_broad_access("D:P"), [])  # empty DACL = nobody
        self.assertEqual(sddl_broad_access("D:(D;;FA;;;WD)(A;OICIIO;FA;;;BU)"), [])  # deny / inherit-only
        self.assertEqual(sddl_broad_access("D:(A;;FR;;;S-1-1-0)"), ["S-1-1-0:FR"])
        self.assertEqual(sddl_broad_access(""), ["no-dacl-information"])

    def test_windows_path_uses_sddl_and_fails_closed(self):
        key = self.sec.state_dir / "browser-pairing.key"
        # RC2.3: allow-list classification needs the running account's SID (resolved from the process token
        # on Windows); off Windows it is injected. Without it the check fails closed.
        me = ["S-1-5-21-1111111111-2222222222-3333333333-1001"]
        self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=lambda p: OPENCODE_INHERITED_SDDL,
                                           trusted_sids=me), ["BU:0x1200a9", "AU:0x1301bf"])
        self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=lambda p: PRIVATE_SDDL, trusted_sids=me), [])
        if not IS_WINDOWS:  # no token SID to resolve here -> fail closed
            self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=lambda p: PRIVATE_SDDL),
                             ["acl-unverifiable:current-account-sid-unknown"])

        def boom(p):
            raise OSError(5, "denied")
        self.assertEqual(key_file_exposure(key, windows=True, sddl_reader=boom, trusted_sids=me),
                         ["acl-unverifiable:OSError"])

    @unittest.skipIf(IS_WINDOWS, "POSIX mode semantics")
    def test_fresh_keys_are_private_posix(self):
        from aqsec.server import ensure_operator_token, key_files
        ensure_operator_token(self.sec.state_dir)
        self.assertEqual(key_privacy_report(key_files(self.sec)), {})

    @unittest.skipIf(IS_WINDOWS, "POSIX analog of the Windows inherited-ACL finding")
    def test_serve_refuses_exposed_key(self):
        from aqsec.server import ensure_operator_token, serve
        ensure_operator_token(self.sec.state_dir)
        os.chmod(self.sec.state_dir / "operator.token", 0o644)
        with self.assertRaises(KeyPrivacyError) as cm:
            serve(self.sec, host="127.0.0.1", port=0, tick_seconds=3600)
        msg = json.loads(str(cm.exception))
        self.assertIn(str(self.sec.state_dir / "operator.token"), msg["files"])
        self.assertNotIn((self.sec.state_dir / "operator.token").read_text().strip(), str(cm.exception))

    @unittest.skipIf(IS_WINDOWS, "POSIX analog")
    def test_cli_init_reports_and_serve_exits_3(self):
        cfg = self.tmp / "cli.json"
        cfg.write_text(json.dumps({"state_dir": str(self.tmp / "cli-state")}), encoding="utf-8")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        run = lambda *a: subprocess.run([sys.executable, "-B", "-m", "aqsec", "--config", str(cfg), *a],
                                        cwd=SRC, env=env, capture_output=True, timeout=60)
        p = run("init")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["key_privacy"]["private"])
        os.chmod(self.tmp / "cli-state" / "browser-pairing.key", 0o644)
        p = run("init")
        self.assertFalse(json.loads(p.stdout)["key_privacy"]["private"])
        p = run("serve", "--port", "0")
        self.assertEqual(p.returncode, 3)
        self.assertIn(b"key files are not private", p.stderr)


class OpenCodeDefectRegisterFile(SecTestCase):
    def test_findings_file_imports_and_flows_to_fix_proposed(self):
        data = json.loads((SRC / "config/defects/OPENCODE-RC1-WIN-findings.json").read_text(encoding="utf-8"))
        res = self.sec.defects.import_report(data, "operator", data["source"])
        self.assertEqual(res["rejected"], [])
        self.assertEqual(len(res["registered"]), 13)
        did = "OPENCODE-RC1-001"
        for to in ("triaged", "reproduced", "root-caused", "fix-proposed"):
            self.sec.defects.update(did, "operator", to, "rc2.1 test")
        from aqsec.defects import DefectError
        with self.assertRaises(DefectError):  # reporter cannot self-verify
            self.sec.defects.update(did, "operator", "fix-verified", "self")
        self.assertTrue(self.sec.defects.summary()["rc2_release_blocked"])


if __name__ == "__main__":
    unittest.main()
