import http.client
import json
import threading
import unittest

from helpers import SecTestCase

from aqsec.server import serve


class ServerTests(SecTestCase):
    overrides = {"browser": {"enabled": True, "allowed_origins": ["https://arena.ai"]}}

    def setUp(self):
        super().setUp()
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

    def req(self, method, path, body=None, headers=None, token=True, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            h["X-AQ-Token"] = self.token
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = raw
        return r.status, dict(r.getheaders()), payload

    def test_token_required(self):
        self.assertEqual(self.req("GET", "/api/state", token=False)[0], 401)
        self.assertEqual(self.req("GET", "/api/state", headers={"X-AQ-Token": "nope"})[0], 401)
        self.assertEqual(self.req("GET", "/api/state")[0], 200)

    def test_token_file_private_and_not_in_responses(self):
        import os
        import stat
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.sec.state_dir / "operator.token").st_mode), 0o600)
        _, _, health = self.req("GET", "/api/health")
        self.assertNotIn(self.token, json.dumps(health))

    def test_host_allowlist(self):
        self.assertEqual(self.req("GET", "/api/state", host="evil.example")[0], 421)

    def test_ui_served_with_csp_and_traversal_blocked(self):
        st, h, body = self.req("GET", "/", token=False)
        self.assertEqual(st, 200)
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'self'", h["Content-Security-Policy"])
        self.assertIn(b"AQUORIMERA Secretary", body)
        for p in ("/ui/../aqsec/server.py", "/ui/%2e%2e/config/permissions.json", "/ui/..%2fstate"):
            self.assertEqual(self.req("GET", p, token=False)[0], 404, p)
        self.assertEqual(self.req("GET", "/ui/app.js", token=False)[0], 200)

    def test_no_inline_script_in_ui(self):
        _, _, body = self.req("GET", "/", token=False)
        self.assertNotIn(b"<script>", body)
        self.assertNotIn(b"onclick=", body)

    def test_body_limit_and_bad_json(self):
        self.assertEqual(self.req("POST", "/api/missions", body=b"{bad")[0], 400)
        big = json.dumps({"mission_id": "AQ-X", "title": "x" * 2_100_000}).encode()
        try:
            status = self.req("POST", "/api/missions", body=big)[0]
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):  # RC2.1: + Windows 10053
            status = 413  # server rejected and closed before the client finished sending
        self.assertEqual(status, 413)
        self.assertEqual(self.sec.store.query("SELECT * FROM missions WHERE mission_id='AQ-X'"), [])

    def test_oversized_content_length_gets_explicit_413(self):
        # RC2.1 (OPENCODE-RC1-013 / W-TEST-02, from OpenCode's minor patch): headers first -
        # rejection must happen before allocating/reading a body.
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.putrequest("POST", "/api/missions")
            c.putheader("X-AQ-Token", self.token)
            c.putheader("Content-Length", "2100000")
            c.putheader("Content-Type", "application/json")
            c.endheaders()
            response = c.getresponse()
            self.assertEqual(response.status, 413)
            self.assertEqual(json.loads(response.read())["error"], "body too large")
        finally:
            c.close()

    def test_mission_flow_over_api(self):
        st, _, m = self.req("POST", "/api/missions", {"mission_id": "AQ-M28-API", "title": "api"})
        self.assertEqual((st, m["state"]), (200, "created"))
        st, _, err = self.req("POST", "/api/missions/AQ-M28-API/transition", {"to": "completed"})
        self.assertEqual(st, 409)
        st, _, _ = self.req("POST", "/api/missions/AQ-M28-API/transition", {"to": "authorized", "as": "arena"})
        self.assertEqual(st, 403)  # UI cannot impersonate agents
        st, _, _ = self.req("POST", "/api/missions/AQ-M28-API/transition",
                            {"to": "evidence-received", "evidence_sha256": ["f" * 64]})
        self.assertIn(st, (400, 409))

    def test_approval_via_api_and_unknown_endpoint(self):
        aid = self.sec.approvals.request("transfer.external", {"x": 1}, "arena")
        st, _, r = self.req("POST", f"/api/approvals/{aid}/decide", {"approve": True})
        self.assertEqual((st, r["state"]), (200, "approved"))
        self.assertEqual(self.req("POST", f"/api/approvals/{aid}/decide", {"approve": True})[0], 409)
        self.assertEqual(self.req("GET", "/api/exec?cmd=whoami")[0], 404)

    def test_browser_endpoint_pairing_and_cors(self):
        key = self.sec.browser.key_path.read_text().strip()
        st, h, _ = self.req("POST", "/api/browser/event", {"kind": "heartbeat"}, token=False,
                            headers={"X-AQ-Pairing": key, "Origin": "https://arena.ai"})
        self.assertEqual(st, 200)
        self.assertEqual(h.get("Access-Control-Allow-Origin"), "https://arena.ai")
        st, h, _ = self.req("POST", "/api/browser/event", {"kind": "heartbeat"}, token=False,
                            headers={"X-AQ-Pairing": key, "Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        self.assertNotIn("Access-Control-Allow-Origin", h)
        self.assertEqual(self.req("POST", "/api/browser/event", {"kind": "heartbeat"}, token=False,
                                  headers={"Origin": "https://arena.ai"})[0], 403)
        self.assertEqual(self.req("OPTIONS", "/api/state", token=False)[0], 403)

    def test_every_read_endpoint_works(self):
        for p in ("/api/state", "/api/health", "/api/agents", "/api/missions", "/api/approvals", "/api/archive",
                  "/api/transfers", "/api/qa", "/api/qa/gate/spendgate", "/api/notifications", "/api/pet",
                  "/api/models", "/api/security", "/api/inventory", "/api/missions/divergence",
                  "/api/route?agent=opencode&classification=L1&size=10", "/api/opencode/status",
                  "/api/memory/search?q=x"):
            st, _, body = self.req("GET", p)
            self.assertEqual(st, 200, (p, body))

    def test_route_plan_never_assumes_connection(self):
        _, _, plan = self.req("GET", "/api/route?agent=gemini&classification=L1&size=10&direction=to-agent")
        self.assertIn("manual", json.dumps(plan).lower())
        _, _, plan = self.req("GET", "/api/route?agent=ghost&classification=L1&size=10")
        self.assertIn("manual", json.dumps(plan).lower())


if __name__ == "__main__":
    unittest.main()
