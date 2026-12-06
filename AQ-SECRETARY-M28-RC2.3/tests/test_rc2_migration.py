"""RC1 -> RC2 state migration (additive schema v1 -> v2) and rollback safety.

Needs the frozen RC1 source tree (AQ_RC1_SRC, default ../../src/AQ-SECRETARY-M28 next to the
RC2 tree in the build workspace). Skipped when RC1 is not available (e.g. in the shipped zip)."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import SRC

from aqsec.app import Secretary
from aqsec.config import load

RC1 = Path(os.environ.get("AQ_RC1_SRC", SRC.parent.parent / "src" / "AQ-SECRETARY-M28"))

RC1_SCRIPT = r"""
import sys, json
sys.path.insert(0, sys.argv[1])
from aqsec import __version__
from aqsec.config import load
from aqsec.app import Secretary
state = sys.argv[2]
cfg = load(None, {"state_dir": state, "archive": {"settle_seconds": 0}}, root=sys.argv[1])
sec = Secretary(cfg)
sec.missions.create("AQ-MIG-1", "created by RC1", "operator")
src = sys.argv[3]
r = sec.archive.ingest(__import__("pathlib").Path(src))
aid = sec.approvals.request("transfer.external", {"x": 1}, "operator")
sec.shutdown()
print(json.dumps({"version": __version__, "sha": r["sha256"], "approval": aid}))
"""


@unittest.skipUnless((RC1 / "aqsec" / "app.py").is_file(), "frozen RC1 source not available")
class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aqsec-mig-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rc1_state_opens_in_rc2_and_keeps_data(self):
        state = self.tmp / "state"
        f = self.tmp / "evidence.txt"
        f.write_text("rc1 evidence\n")
        out = subprocess.run([sys.executable, "-B", "-c", RC1_SCRIPT, str(RC1), str(state), str(f)],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        rc1 = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual(rc1["version"], "0.28.0-rc1")
        db = state / "secretary.sqlite3"
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        v1_tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        v1 = con.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0]
        con.close()
        self.assertNotIn("ops_jobs", v1_tables)
        # open with RC2
        cfg = load(None, {"state_dir": str(state), "archive": {"settle_seconds": 0}}, root=SRC)
        sec = Secretary(cfg)
        try:
            self.assertEqual(sec.recovery_report["schema"]["migrated_from"], v1)
            self.assertEqual(sec.store.meta_get("schema_version"), "2")
            self.assertEqual(sec.missions.get("AQ-MIG-1")["title"], "created by RC1")
            self.assertEqual(sec.store.one("SELECT status FROM archive_items WHERE sha256=?", (rc1["sha"],))["status"], "stored")
            self.assertEqual(sec.approvals.status(rc1["approval"]), "pending")
            self.assertTrue(sec.security_view()["audit_verify"]["ok"])  # hash chain intact across versions
            j = sec.ops.enqueue("noop", {}, "operator", "post-migration")
            sec.ops.run_once()
            self.assertEqual(sec.ops.get(j["id"])["status"], "succeeded")
        finally:
            sec.shutdown()
        # rollback: RC1 code can still open the migrated DB (additive schema, unknown tables ignored)
        back = subprocess.run([sys.executable, "-B", "-c",
                               "import sys;sys.path.insert(0,sys.argv[1]);from aqsec.config import load;"
                               "from aqsec.app import Secretary;"
                               "s=Secretary(load(None,{'state_dir':sys.argv[2]},root=sys.argv[1]));"
                               "print(s.missions.get('AQ-MIG-1')['state']);s.shutdown()", str(RC1), str(state)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(back.returncode, 0, back.stderr)
        self.assertEqual(back.stdout.strip().splitlines()[-1], "created")


if __name__ == "__main__":
    unittest.main()
