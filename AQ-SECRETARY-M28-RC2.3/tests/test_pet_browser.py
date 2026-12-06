import json
import unittest

from helpers import SRC, SecTestCase

from aqsec.browser import BrowserError
from aqsec.pet import PRIORITY, ThemeError, load_theme


class PetTests(SecTestCase):
    def setUp(self):
        super().setUp()
        self.sec.pet.acknowledge()  # clear seed-driven critical-defect

    def test_priority_order(self):
        p = self.sec.pet
        p.on_event("file-received")
        p.on_event("agent-working")
        self.assertEqual(p.current()["state"], "file-received")
        p.on_event("captcha", "arena")
        p.on_event("mission-completed")
        self.assertEqual(p.current()["state"], "captcha")
        p.on_event("critical-defect", "CB-SG-1")
        self.assertEqual(p.current()["state"], "critical-defect")

    def test_sticky_until_acknowledged_and_decay(self):
        p = self.sec.pet
        p.on_event("human-required")
        p.on_event("archive-verified")
        later = p.history()[0]["at_epoch"] + 10 ** 6
        self.assertEqual(p.current(now=later)["state"], "human-required")  # sticky survives decay
        p.acknowledge("human-required")
        self.assertEqual(p.current(now=later)["state"], "idle")             # non-sticky decayed
        self.assertEqual(p.current()["state"], "archive-verified")

    def test_unknown_event_ignored(self):
        self.assertIsNone(self.sec.pet.on_event("rm -rf"))

    def test_shipped_theme_complete_and_replaceable(self):
        theme = load_theme(SRC / "config" / "pet-theme-default.json")
        self.assertEqual(set(theme["states"]), set(PRIORITY))
        bad = self.tmp / "bad-theme.json"
        for snd in ({"type": "file", "path": "https://x/y.wav"}, {"type": "file", "path": "../../x.wav"},
                    {"type": "file", "path": "C:\\Windows\\x.wav"}, {"type": "tone", "freq": 20000, "ms": 100},
                    {"type": "exec", "cmd": "calc"}):
            t = json.loads(json.dumps(theme))
            t["states"]["idle"]["sound"] = snd
            bad.write_text(json.dumps(t))
            with self.assertRaises(ThemeError, msg=str(snd)):
                load_theme(bad)
        t = json.loads(json.dumps(theme))
        del t["states"]["captcha"]
        bad.write_text(json.dumps(t))
        with self.assertRaises(ThemeError):
            load_theme(bad)

    def test_sound_can_be_disabled(self):
        sec = self.make({"notifications": {"sound": False}})
        sec.pet.on_event("critical-defect")
        self.assertIsNone(sec.pet.current()["appearance"]["sound"])
        sec.shutdown()


class BrowserTests(SecTestCase):
    overrides = {"browser": {"enabled": True, "allowed_origins": ["https://arena.ai"], "rate_per_minute": 5}}
    ORIGIN = "https://arena.ai"

    def key(self):
        return self.sec.browser.key_path.read_text().strip()

    def test_disabled_by_default(self):
        sec = self.make({"browser": {"enabled": False}})
        with self.assertRaises(BrowserError):
            sec.browser.handle(self.ORIGIN, sec.browser.key_path.read_text().strip(), {"kind": "heartbeat"})
        sec.shutdown()

    def test_key_file_private(self):
        import os
        import stat
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.sec.browser.key_path).st_mode), 0o600)

    def test_rejects_bad_key_origin_kind_ref(self):
        b = self.sec.browser
        with self.assertRaises(BrowserError):
            b.handle(self.ORIGIN, "wrong", {"kind": "heartbeat"})
        with self.assertRaises(BrowserError):
            b.handle("https://evil.example", self.key(), {"kind": "heartbeat"})
        with self.assertRaises(BrowserError):
            b.handle(self.ORIGIN, self.key(), {"kind": "click-button"})
        with self.assertRaises(BrowserError):
            b.handle(self.ORIGIN, self.key(), {"kind": "heartbeat", "conversation_ref": "../../etc"})

    def test_rate_limit(self):
        for _ in range(5):
            self.sec.browser.handle(self.ORIGIN, self.key(), {"kind": "heartbeat"})
        with self.assertRaises(BrowserError):
            self.sec.browser.handle(self.ORIGIN, self.key(), {"kind": "heartbeat"})

    def test_export_requires_user_action_and_lands_untrusted(self):
        with self.assertRaises(BrowserError):
            self.sec.browser.handle(self.ORIGIN, self.key(), {"kind": "export", "text": "x"})
        r = self.sec.browser.handle(self.ORIGIN, self.key(), {"kind": "export", "user_initiated": True,
                                                              "text": "AQ-M28 transcript", "conversation_ref": "c-1"})
        f = self.sec.archive.inbox / r["inbox_file"]
        self.assertTrue(f.read_text().startswith("<!-- source: browser export"))
        self.assertIn("untrusted=true", f.read_text())

    def test_captcha_is_escalated_never_handled(self):
        self.sec.pet.acknowledge()
        ms = self.sec.missions
        ms.create("AQ-M28-BROWSER", "web job", "operator")
        ms.transition("AQ-M28-BROWSER", "authorized", "operator")
        ms.transition("AQ-M28-BROWSER", "assigned", "operator", assignee="arena")
        ms.transition("AQ-M28-BROWSER", "running", "arena")
        r = self.sec.browser.handle(self.ORIGIN, self.key(), {"kind": "captcha-detected", "conversation_ref": "c-2",
                                                              "mission_id": "AQ-M28-BROWSER"})
        self.assertEqual(r, {"accepted": True, "kind": "captcha-detected"})  # nothing to "solve", no token returned
        self.assertEqual(ms.get("AQ-M28-BROWSER")["state"], "waiting-human")
        self.assertEqual(self.sec.pet.current()["state"], "captcha")
        self.assertTrue(any(n["kind"] == "captcha" and n["severity"] == "high"
                            for n in self.sec.notifications.list()))

    def test_template_off_by_default(self):
        js = (SRC / "browser" / "aq-secretary-observer.user.js").read_text(encoding="utf-8")
        self.assertIn("const ENABLED = false;", js)
        self.assertIn('const PAIRING_KEY = "";', js)
        for forbidden in (".click()", "submit(", "solve", "eval("):
            self.assertNotIn(forbidden, js)


if __name__ == "__main__":
    unittest.main()
