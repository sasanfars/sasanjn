"""Module K against the REAL Microsoft Playwright MCP server + a real headless Chromium.

Skipped unless AQ_PLAYWRIGHT_MCP is set (e.g. "node /path/to/@playwright/mcp/cli.js" or
"npx --no-install @playwright/mcp@0.0.86"). Optional:
  AQ_CHROMIUM          executable path of the browser (otherwise Playwright's default channel)
  AQ_CHROMIUM_ARGS     extra launch args, space separated (e.g. sandbox flags inside containers)
  AQ_CHROMIUM_ENV      JSON object of extra environment variables for the MCP process
  AQ_BROWSER_CHANNEL   browser channel for Playwright MCP --browser (e.g. msedge on Windows, chrome)
The site is a synthetic page served by this test on 127.0.0.1 (random port); no external network.
"""

import hashlib
import json
import os
import shlex
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from helpers import SRC, SecTestCase, _merge

from aqsec.app import Secretary
from aqsec.config import load

MCP = os.environ.get("AQ_PLAYWRIGHT_MCP", "")
REPORT = b"synthetic mission report\nline 2\n"

PAGES = {
    "/": ("<html><head><title>AQ synthetic board</title></head><body><h1>Mission board</h1>"
          "<a id='dl' href='/report.txt' download='report.txt'>Download report</a>"
          "<input type='file' id='up' onchange=\"document.getElementById('st2').textContent='uploaded:'+this.files[0].name\">"
          "<p id='st2'>no upload</p>"
          "<button id='go' onclick=\"document.getElementById('st').textContent='Job finished'\">Run</button>"
          "<p id='st'>Job running</p><a id='cap' href='/check'>next</a><a id='off' href='/away'>away</a></body></html>"),
    "/check": "<html><head><title>Check</title></head><body><h1>Please verify you are human</h1></body></html>",
}


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/report.txt":
            body, ctype = REPORT, "text/plain"
        elif self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://localhost:9/elsewhere")
            self.end_headers()
            return
        else:
            body, ctype = PAGES.get(self.path, "<html><body>404</body></html>").encode(), "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(MCP, "AQ_PLAYWRIGHT_MCP not set (real Playwright MCP integration test)")
class RealPlaywrightMCPTests(SecTestCase):
    def setUp(self):
        super().setUp()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.origin = f"127.0.0.1:{self.httpd.server_address[1]}"
        self.sec.shutdown()
        bc = {"enabled": True, "mcp_command": shlex.split(MCP, posix=os.name != "nt"), "headless": True, "call_timeout_seconds": 90,
              "executable_path": os.environ.get("AQ_CHROMIUM", ""), "browser": os.environ.get("AQ_BROWSER_CHANNEL", ""),
              "launch_args": shlex.split(os.environ.get("AQ_CHROMIUM_ARGS", ""), posix=os.name != "nt"),
              "env": json.loads(os.environ.get("AQ_CHROMIUM_ENV", "{}")),
              "profiles": {"real": {"agent": "opencode", "allowed_domains": [self.origin],
                                    "allowed_actions": ["navigate", "snapshot", "click", "upload", "tabs", "screenshot",
                                                        "wait_for"],
                                    "status_markers": {"completed": ["Job finished"], "running": ["Job running"]}}}}
        ov = {"state_dir": str(self.tmp / "state"), "browser_controller": bc,
              "archive": {"inbox": str(self.tmp / "state/inbox"), "outbox": str(self.tmp / "state/outbox"),
                          "store": str(self.tmp / "state/store"), "quarantine": str(self.tmp / "state/quarantine"),
                          "settle_seconds": 0}}
        self.sec = Secretary(load(None, _merge(ov, {}), root=SRC))

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def test_real_browser_end_to_end(self):
        b = self.sec.browserctl
        sid = b.open_session("real", "opencode", "AQ-RC2-REAL")["session_id"]
        self.assertTrue(b.session(sid)["alive"])
        base = f"http://{self.origin}/"
        r = b.act(sid, "opencode", "navigate", {"url": base})
        self.assertEqual(r["title"], "AQ synthetic board")
        self.assertEqual(r["observed_status"], "running")
        # interaction + mission status detection
        r = b.act(sid, "opencode", "click", {"target": "#go", "element": "Run button"}, step_key="real:run:1")
        self.assertEqual(r["observed_status"], "completed", r)
        dup = b.act(sid, "opencode", "click", {"target": "#go", "element": "Run button"}, step_key="real:run:1")
        self.assertTrue(dup["duplicate"])
        # download -> verified -> archive
        r = b.act(sid, "opencode", "click", {"target": "#dl", "element": "Download report"}, step_key="real:dl:1")
        d = (r.get("downloads") or [{}])[0]
        if d.get("state") != "verified":
            b.act(sid, "opencode", "wait_for", {"time": 2})
            d = self.sec.store.one("SELECT * FROM browser_downloads ORDER BY id DESC LIMIT 1") or {}
        self.assertEqual(d.get("state"), "verified", r)
        self.assertEqual(d["sha256"], hashlib.sha256(REPORT).hexdigest())
        self.assertEqual(self.sec.store.one("SELECT status FROM archive_items WHERE sha256=?", (d["sha256"],))["status"], "stored")
        # approved upload of a stored archive item through the file chooser
        item = self.stored("deliverable.txt", "deliverable\n")
        aid = self.sec.approvals.request("browser.upload", {"sha256": item["sha256"], "session_id": sid}, "opencode")
        self.sec.approvals.decide(aid, True, "operator", "real test")
        b.act(sid, "opencode", "click", {"target": "#up", "element": "file input"}, step_key="real:chooser:1")
        b.act(sid, "opencode", "upload", {"sha256": item["sha256"], "approval_id": aid}, step_key="real:up:1")
        snap = b.act(sid, "opencode", "snapshot", {})
        ev = self.sec.store.one("SELECT evidence_path FROM browser_actions WHERE session_id=? AND action='snapshot' "
                                "ORDER BY id DESC LIMIT 1", (sid,))["evidence_path"]
        from pathlib import Path
        self.assertIn("uploaded:", Path(ev).read_text(encoding="utf-8"))
        self.assertEqual(snap["challenge"]["kind"], "none")
        # challenge detection pauses only this session
        r = b.act(sid, "opencode", "click", {"target": "#cap", "element": "next"}, step_key="real:cap:1")
        self.assertEqual(r["challenge"]["kind"], "captcha")
        self.assertEqual(b.session(sid)["state"], "challenge")
        # read-only screenshot for the owner
        shot = b.screenshot(sid, "operator")
        self.assertTrue(shot["data"])
        # emergency stop kills the real browser process
        proc = b.clients[sid].proc
        b.estop("operator", "real test")
        proc.wait(timeout=20)
        self.assertIsNotNone(proc.returncode)
        b.clear_estop("operator")

    def test_real_redirect_off_allowlist_halts(self):
        b = self.sec.browserctl
        sid = b.open_session("real", "opencode")["session_id"]
        b.act(sid, "opencode", "navigate", {"url": f"http://{self.origin}/"})
        r = b.act(sid, "opencode", "click", {"target": "#off", "element": "away"}, step_key="real:off:1")
        self.assertTrue(r.get("halted"), r)
        self.assertEqual(b.session(sid)["state"], "violation")

    def test_real_crash_recovery_persistent_profile(self):
        b = self.sec.browserctl
        sid = b.open_session("real", "opencode")["session_id"]
        b.act(sid, "opencode", "navigate", {"url": f"http://{self.origin}/"})
        b.clients[sid].kill()  # simulate browser/MCP crash
        self.assertEqual(b.health_check(), [sid])
        ev = self.sec.recovery.run("tick")
        self.assertTrue(any(e.get("outcome") == "recovered" for e in ev), ev)
        s = b.session(sid)
        self.assertEqual((s["state"], s["restarts"]), ("active", 1))
        self.assertTrue((self.sec.r(self.sec.cfg["browser_controller"]["profiles_dir"]) / "real").is_dir())


if __name__ == "__main__":
    unittest.main()
