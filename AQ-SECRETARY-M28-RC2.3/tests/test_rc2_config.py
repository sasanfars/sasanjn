"""RC2 configuration template + policy defaults."""

import os
import unittest

from helpers import SRC, SecTestCase

from aqsec.browserctl import BrowserController
from aqsec.config import ConfigError, load


class Rc2ConfigTests(SecTestCase):
    def test_template_loads_with_everything_off(self):
        cfg = load(str(SRC / "config/secretary.example.json"), {"state_dir": str(self.tmp / "t")})
        self.assertFalse(cfg["browser_controller"]["enabled"])
        self.assertFalse(cfg["remote"]["enabled"])
        self.assertFalse(cfg["challenge"]["auto_test_challenge"])
        self.assertEqual(cfg["server"]["host"], "127.0.0.1")
        self.assertIn("arena.ai", cfg["browser_controller"]["denied_domains"])
        self.assertEqual(cfg["browser_controller"]["automation_permitted_services"], [])

    def test_mcp_script_path_resolved_against_install_root(self):
        cfg = load(str(SRC / "config/secretary.example.json"), {"state_dir": str(self.tmp / "t")})
        bc = BrowserController(self.sec.store, cfg, self.sec.permissions, self.sec.approvals, self.sec.archive,
                               self.sec.challenges, self.sec.publish)
        cmd = bc._command()
        self.assertEqual(cmd[0], "node")
        self.assertTrue(os.path.isabs(cmd[1]) and cmd[1].endswith("cli.js"))
        argv = bc._argv("example-research", self.tmp, True)
        self.assertIn("--user-data-dir", argv)
        self.assertFalse(any(a.startswith(("--port", "--host", "--cdp-endpoint", "--remote-debugging")) for a in argv))

    def test_credential_like_keys_rejected(self):
        with self.assertRaises(ConfigError):
            load(None, {"state_dir": str(self.tmp / "x"), "remote": {"api_key": "abc"}}, root=SRC)


if __name__ == "__main__":
    unittest.main()
