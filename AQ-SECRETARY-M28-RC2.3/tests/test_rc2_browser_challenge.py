"""RC2 modules K (Browser Controller) + L (AQ-CAPTCHA-HANDLER) - synthetic, mock MCP transport.

The real Playwright MCP path is exercised separately in test_rc2_playwright_real.py
(skipped unless AQ_PLAYWRIGHT_MCP is configured)."""

import json
import unittest

from helpers import SecTestCase
from mock_mcp import MockMCP, SyntheticSite, factory

from aqsec.app import Secretary
from aqsec.browserctl import BrowserController, BrowserPolicyError, url_decision
from aqsec.challenge import ChallengeError, ChallengeHandler, detect
from aqsec.config import load
from helpers import SRC, _merge

ALL = ["navigate", "back", "snapshot", "click", "type", "fill_form", "select", "press_key", "wait_for", "tabs",
       "upload", "screenshot", "handle_dialog"]


def browser_cfg(tmp, extra_profile=None):
    prof = {"agent": "opencode", "allowed_domains": ["site.test", "owner-test.test"], "allowed_actions": ALL,
            "status_markers": {"completed": ["Job finished"], "failed": ["Job failed"], "running": ["Job running"]}}
    prof.update(extra_profile or {})
    return {"browser_controller": {"enabled": True, "profiles": {"synthetic": prof,
                                                                 "chatgpt-only": {"agent": "chatgpt",
                                                                                  "allowed_domains": ["site.test"],
                                                                                  "allowed_actions": ["navigate", "snapshot"]}}},
            "challenge": {"auto_test_challenge": True,
                          "owner_test_sites": [{"host": "owner-test.test", "vendor": "recaptcha-v2",
                                                "sitekey": "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
                                                "widget_target": "#test-widget"}]}}


def make_site():
    s = SyntheticSite()
    s.page("https://site.test/", "Home", "link \"Jobs\" Welcome",
           links={"#jobs": "https://site.test/jobs"}, downloads={"#dl": ("report.txt", b"synthetic report\n"),
                                                                  "#partial": ("big.bin.crdownload", b"\x00" * 10)})
    s.page("https://site.test/jobs", "Jobs", "Job running", submit={"#submit": "https://site.test/done"},
           file_chooser={"#upload": 1})
    s.page("https://site.test/done", "Done", "Job finished - result ready")
    s.page("https://site.test/go-away", "Redirect", "", redirect="https://evil.test/phish")
    s.page("https://owner-test.test/form", "Owner test form", "recaptcha I'm not a robot", test_widget={"#test-widget": 1},
           after="Verified. Form ready")
    return s


class BrowserBase(SecTestCase):
    def setUp(self):
        super().setUp()
        MockMCP.instances.clear()
        self.site = make_site()
        self.sec.shutdown()
        self.sec = self.make_b()

    def make_b(self, extra=None):
        ov = {"state_dir": str(self.tmp / "state"),
              "archive": {"inbox": str(self.tmp / "state/inbox"), "outbox": str(self.tmp / "state/outbox"),
                          "store": str(self.tmp / "state/store"), "quarantine": str(self.tmp / "state/quarantine"),
                          "settle_seconds": 0},
              "transfers": {"mock_remote_dir": str(self.tmp / "remote"), "base_backoff_seconds": 0,
                            "manual_manifest_dir": str(self.tmp / "state/outbox/manual-uploads")}}
        cfg = load(None, _merge(_merge(ov, browser_cfg(self.tmp)), extra or {}), root=SRC)
        return Secretary(cfg, transport_factory=factory(self.site))

    def running_mission(self, mid="AQ-RC2-BROWSER-1", agent="opencode"):
        m = self.sec.missions
        m.create(mid, "browser mission", "operator")
        m.transition(mid, "authorized", "operator")
        m.transition(mid, "assigned", "operator", assignee=agent)
        m.transition(mid, "running", "operator")
        return mid

    def open(self, mission=None, actor="opencode"):
        return self.sec.browserctl.open_session("synthetic", actor, mission)["session_id"]


class BrowserTests(BrowserBase):


    def test_navigate_click_snapshot_and_evidence(self):
        b = self.sec.browserctl
        sid = self.open()
        r = b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        self.assertEqual(r["page_url"], "https://site.test/")
        self.assertEqual(r["challenge"]["kind"], "none")
        r = b.act(sid, "opencode", "click", {"target": "#jobs", "element": "Jobs link"}, step_key="s-jobs")
        self.assertEqual(r["page_url"], "https://site.test/jobs")
        self.assertEqual(r["observed_status"], "running")
        acts = self.sec.store.query("SELECT * FROM browser_actions WHERE session_id=? ORDER BY id", (sid,))
        self.assertEqual([a["decision"] for a in acts], ["allow", "allow"])
        self.assertTrue(all(a["evidence_path"] for a in acts))
        self.assertTrue(all(a["result_sha256"] for a in acts))

    def test_domain_allowlist_and_denied_services(self):
        b = self.sec.browserctl
        sid = self.open()
        for url in ("https://evil.test/", "file:///etc/hosts", "https://user:pw@site.test/", "https://arena.ai/",
                    "https://chat.lmarena.ai/", "javascript:alert(1)"):
            with self.assertRaises(BrowserPolicyError, msg=url):
                b.act(sid, "opencode", "navigate", {"url": url})
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM browser_actions WHERE decision='deny'")["n"], 6)
        # arena automation is denied even if a profile lists it, unless the service permits automation
        ok, why = url_decision("https://arena.ai/x", ["arena.ai"], ["arena.ai", "*.arena.ai"], [])
        self.assertFalse(ok)
        self.assertIn("not permitted automation", why)
        ok, _ = url_decision("https://arena.ai/x", ["arena.ai"], ["arena.ai"], ["arena.ai"])
        self.assertTrue(ok)

    def test_redirect_off_allowlist_halts_session(self):
        b = self.sec.browserctl
        sid = self.open()
        r = b.act(sid, "opencode", "navigate", {"url": "https://site.test/go-away"})
        self.assertTrue(r["halted"])
        self.assertEqual(b.session(sid)["state"], "violation")
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        self.assertEqual(self.sec.store.one("SELECT COUNT(*) n FROM security_events WHERE kind='browser-off-allowlist'")["n"], 1)

    def test_per_agent_profiles_and_action_allowlist(self):
        b = self.sec.browserctl
        with self.assertRaises(BrowserPolicyError):
            b.open_session("synthetic", "chatgpt")  # profile belongs to opencode
        with self.assertRaises(BrowserPolicyError):
            b.open_session("synthetic", "qa-adapter")  # no browser.control
        sid = b.open_session("chatgpt-only", "chatgpt")["session_id"]
        b.act(sid, "chatgpt", "navigate", {"url": "https://site.test/"})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "chatgpt", "click", {"target": "#jobs"}, step_key="x")
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})

    def test_forbidden_tools_and_launch_args(self):
        b = self.sec.browserctl
        sid = self.open()
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "evaluate", {"function": "() => document.cookie"})
        for bad in (["--remote-debugging-port=9222"], ["--port", "8931"]):
            cfg = load(None, _merge(browser_cfg(self.tmp), {"state_dir": str(self.tmp / "s2"),
                                                            "browser_controller": {"launch_args": bad}}), root=SRC)
            with self.assertRaises(BrowserPolicyError):
                BrowserController(self.sec.store, cfg, self.sec.permissions, self.sec.approvals, self.sec.archive,
                                  self.sec.challenges, self.sec.publish)

    def test_submit_needs_step_key_and_duplicates_are_prevented(self):
        b = self.sec.browserctl
        sid = self.open()
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/jobs"})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "click", {"target": "#submit"})
        b.act(sid, "opencode", "click", {"target": "#submit"}, step_key="mission-x:submit:1")
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/jobs"})
        r = b.act(sid, "opencode", "click", {"target": "#submit"}, step_key="mission-x:submit:1")
        self.assertTrue(r["duplicate"])
        self.assertEqual(len(self.site.submissions), 1)

    def test_credentials_are_never_typed(self):
        b = self.sec.browserctl
        sid = self.open()
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "type", {"target": "#pw", "element": "Password", "text": "hunter2"})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "type", {"target": "#q", "text": "ghp_" + "a" * 36})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "fill_form", {"fields": [{"name": "password", "value": "x"}]}, step_key="f1")

    def test_download_verified_and_archived(self):
        b = self.sec.browserctl
        sid = self.open("AQ-RC2-DL")
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        r = b.act(sid, "opencode", "click", {"target": "#dl"}, step_key="dl-1")
        d = r["downloads"][0]
        self.assertEqual(d["state"], "verified")
        import hashlib
        self.assertEqual(d["sha256"], hashlib.sha256(b"synthetic report\n").hexdigest())
        item = self.sec.store.one("SELECT * FROM archive_items WHERE sha256=?", (d["sha256"],))
        self.assertEqual(item["status"], "stored")
        r2 = b.act(sid, "opencode", "click", {"target": "#partial"}, step_key="dl-2")
        self.assertEqual(r2["downloads"][0]["state"], "interrupted")
        self.assertEqual(len(b.interrupted_downloads()), 1)
        ev = self.sec.recovery.run("tick")
        self.assertTrue(any(e["kind"] == "download-interrupted" for e in ev))

    def test_upload_requires_stored_item_and_single_use_approval(self):
        b = self.sec.browserctl
        sid = self.open()
        item = self.stored("deliverable.txt", "deliverable bytes\n")
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/jobs"})
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "upload", {"sha256": item["sha256"]}, step_key="up-1")
        aid = self.sec.approvals.request("browser.upload", {"sha256": item["sha256"], "session_id": sid}, "opencode")
        with self.assertRaises(BrowserPolicyError):  # not yet approved
            b.act(sid, "opencode", "upload", {"sha256": item["sha256"], "approval_id": aid}, step_key="up-1")
        self.sec.approvals.decide(aid, True, "operator", "ok")
        b.act(sid, "opencode", "click", {"target": "#upload"}, step_key="open-chooser")
        b.act(sid, "opencode", "upload", {"sha256": item["sha256"], "approval_id": aid}, step_key="up-1")
        self.assertEqual(self.site.submissions[-1]["bytes"], b"deliverable bytes\n")
        with self.assertRaises(BrowserPolicyError):  # consumed
            b.act(sid, "opencode", "upload", {"sha256": item["sha256"], "approval_id": aid}, step_key="up-2")

    def test_emergency_stop(self):
        b = self.sec.browserctl
        sid = self.open()
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        res = b.estop("operator", "test")
        self.assertIn(sid, res["killed_sessions"])
        self.assertFalse(MockMCP.instances[-1].alive())
        with self.assertRaises(BrowserPolicyError):
            b.open_session("synthetic", "opencode")
        self.assertEqual(self.sec.ops.run_once(), [])  # ops engine also halts
        self.assertEqual(self.sec.ops.paused_reason, "emergency stop active")
        with self.assertRaises(BrowserPolicyError):
            b.clear_estop("system")
        b.clear_estop("operator")
        self.open()
        crit = self.sec.store.one("SELECT * FROM gw_notifications WHERE kind='estop'")
        self.assertEqual(crit["priority"], "critical")

    def test_crash_recovery_renavigates_without_replaying_submit(self):
        b = self.sec.browserctl
        sid = self.open()
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/jobs"})
        MockMCP.instances[-1].fail_next = "browser_click"
        from aqsec.mcp_stdio import MCPError
        with self.assertRaises(MCPError):
            b.act(sid, "opencode", "click", {"target": "#submit"}, step_key="sub-crash")
        self.assertEqual(b.session(sid)["state"], "crashed")
        self.assertEqual(self.sec.store.one("SELECT state FROM browser_steps WHERE step_key='sub-crash'")["state"], "unknown")
        ev = self.sec.recovery.run("tick")
        self.assertTrue(any(e.get("outcome") == "recovered" for e in ev))
        s = b.session(sid)
        self.assertEqual((s["state"], s["restarts"]), ("active", 1))
        calls = [c[0] for c in MockMCP.instances[-1].calls]
        self.assertEqual(calls, ["browser_navigate"])  # GET only, no click replay
        self.assertEqual(self.site.submissions, [])
        with self.assertRaises(BrowserPolicyError):
            b.resolve_step("sub-crash", "succeeded", "opencode")
        self.assertEqual(b.resolve_step("sub-crash", "failed", "operator")["state"], "cleared-for-retry")

    def test_restart_limit(self):
        b = self.sec.browserctl
        sid = self.open()
        for _ in range(4):
            MockMCP.instances[-1].crash()
            self.sec.recovery.run("tick")
        self.assertIn(b.session(sid)["state"], ("closed",))
        self.assertTrue(self.sec.store.one("SELECT 1 x FROM gw_notifications WHERE title LIKE '%keeps crashing%'"))

    def test_manual_authentication_flow(self):
        b = self.sec.browserctl
        sid = self.open()
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        with self.assertRaises(BrowserPolicyError):
            b.begin_manual_auth(sid, "opencode")
        b.begin_manual_auth(sid, "operator")
        self.assertFalse(MockMCP.instances[-1].headless)  # headed for the owner
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})  # automation paused
        b.end_manual_auth(sid, "operator")
        self.assertTrue(MockMCP.instances[-1].headless)
        self.assertEqual(b.session(sid)["state"], "active")

    def test_paused_mission_blocks_browser_actions_only_for_that_mission(self):
        b = self.sec.browserctl
        sid = self.open("AQ-RC2-P1")
        self.sec.ops.pause_mission("AQ-RC2-P1", "operator", "owner away")
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})
        b.act(sid, "opencode", "snapshot", {})  # read-only allowed
        self.sec.ops.resume_mission("AQ-RC2-P1", "operator")
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/"})

    def test_screenshot_view_is_read_only(self):
        b = self.sec.browserctl
        sid = self.open()
        shot = b.screenshot(sid, "operator")
        self.assertEqual(shot["mime"], "image/png")
        self.assertTrue(shot["data"])


class ChallengeTests(BrowserBase):
    def test_detect_kinds(self):
        cases = {"Please verify you are human": "captcha", "recaptcha iframe": "captcha", "hCaptcha": "captcha",
                 "Checking your browser before accessing": "security-check", "Access denied": "access-blocked",
                 "429 Too Many Requests": "rate-limited", "Your session has expired": "session-expired",
                 'textbox "Password"': "auth-required", "Enter the verification code": "auth-required",
                 "Job running": "none"}
        for text, kind in cases.items():
            self.assertEqual(detect(text)["kind"], kind, text)

    def test_challenge_pauses_one_mission_and_notifies_human(self):
        b = self.sec.browserctl
        m1 = self.running_mission("AQ-RC2-CH-1")
        m2 = self.running_mission("AQ-RC2-CH-2", agent="chatgpt")
        sid = self.open(m1)
        b.act(sid, "opencode", "navigate", {"url": "https://site.test/jobs"})
        self.site.challenge_after_submit = "Checking your browser... verify you are human"
        r = b.act(sid, "opencode", "click", {"target": "#submit"}, step_key="sub-1")
        self.assertEqual(r["challenge"]["kind"], "captcha")
        # mission state preserved + moved to waiting-human, step outcome unknown (server may have processed it)
        self.assertEqual(self.sec.missions.get(m1)["state"], "waiting-human")
        self.assertEqual(self.sec.store.one("SELECT state FROM browser_steps WHERE step_key='sub-1'")["state"], "unknown")
        lanes = self.sec.challenges.lanes(m1)
        self.assertEqual(lanes["browser"]["state"], "blocked")
        self.assertNotIn("server", lanes)  # server-side processing is NOT declared failed
        n = self.sec.store.one("SELECT * FROM gw_notifications WHERE kind='captcha'")
        self.assertEqual(n["priority"], "high")
        self.assertTrue(self.sec.store.one("SELECT 1 x FROM gw_deliveries WHERE notification_id=? AND target='desktop'", (n["id"],)))
        # automation of this session is blocked; no auto-solve attempt was made
        with self.assertRaises(BrowserPolicyError):
            b.act(sid, "opencode", "click", {"target": "#submit"}, step_key="sub-1b")
        self.assertEqual(len(self.site.submissions), 1)
        # unrelated mission continues
        self.assertEqual(self.sec.missions.get(m2)["state"], "running")
        j = self.sec.ops.enqueue("noop", {"echo": "m2"}, "operator", "m2-work", mission_id=m2, agent_id="chatgpt")
        self.sec.ops.run_once()
        self.assertEqual(self.sec.ops.get(j["id"])["status"], "succeeded")
        # owner completes the check -> re-check must be clean before resuming
        r = b.recheck(sid)
        self.assertEqual(r["challenge_state"], "open")
        self.site.cleared.add("https://site.test/done")
        r = b.recheck(sid)
        self.assertEqual(r["challenge_state"], "resolved")
        self.assertEqual(self.sec.missions.get(m1)["state"], "running")
        self.assertEqual(b.session(sid)["state"], "active")
        # the submit is NOT replayed: duplicate submission prevented until the owner resolves the unknown step
        self.assertEqual(len(self.site.submissions), 1)
        self.assertEqual(self.sec.store.one("SELECT state FROM browser_steps WHERE step_key='sub-1'")["state"], "unknown")

    def test_owner_test_key_site_is_auto_handled_only_there(self):
        b = self.sec.browserctl
        sid = self.open()
        r = b.act(sid, "opencode", "navigate", {"url": "https://owner-test.test/form"})
        self.assertTrue(r["auto_test_challenge"]["resolved"])
        c = self.sec.challenges.get(r["challenge_id"])
        self.assertEqual((c["mode"], c["state"]), ("owner-test-key", "resolved"))
        # same captcha text on a non-owner domain => human
        self.site.page("https://site.test/captcha", "x", "recaptcha I'm not a robot")
        r = b.act(sid, "opencode", "navigate", {"url": "https://site.test/captcha"})
        self.assertNotIn("auto_test_challenge", r)
        self.assertEqual(b.session(sid)["state"], "challenge")

    def test_only_official_test_keys_accepted_for_auto_handling(self):
        cfg = load(None, {"state_dir": str(self.tmp / "s3"), "challenge": {"auto_test_challenge": True, "owner_test_sites": [
            {"host": "x.test", "vendor": "recaptcha-v2", "sitekey": "6Lc_REAL_PRODUCTION_KEY", "widget_target": "#w"}]}},
                   root=SRC)
        with self.assertRaises(ChallengeError):
            ChallengeHandler(self.sec.store, cfg, self.sec.missions, self.sec.publish, self.sec.permissions)

    def test_auto_handling_off_by_default(self):
        cfg = load(None, {"state_dir": str(self.tmp / "s4")}, root=SRC)
        self.assertFalse(cfg["challenge"]["auto_test_challenge"])
        h = ChallengeHandler(self.sec.store, cfg, self.sec.missions, self.sec.publish, self.sec.permissions)
        self.assertIsNone(h.test_site_for("https://owner-test.test/form", "recaptcha"))

    def test_session_expired_requests_manual_auth(self):
        b = self.sec.browserctl
        m = self.running_mission("AQ-RC2-EXP")
        sid = self.open(m)
        self.site.page("https://site.test/expired", "Login", "Your session has expired. Please sign in again")
        r = b.act(sid, "opencode", "navigate", {"url": "https://site.test/expired"})
        self.assertEqual(r["challenge"]["kind"], "session-expired")
        self.assertTrue(self.sec.store.one("SELECT 1 x FROM gw_notifications WHERE kind='human-required'"))
        self.assertEqual(self.sec.missions.get(m)["state"], "waiting-human")


if __name__ == "__main__":
    unittest.main()
