"""Companion owner dashboard + API for the Multi-Secretary extension.

Deliberately a SEPARATE small server (default :8739): the RC2.3 baseline server
(aqsec/server.py) stays byte-identical. This server shares the RC2.3 design
system (ui/style.css is served straight from the baseline tree) and the same
operator-token model: no endpoint answers without the token, mutations are
operator-only. SIMULATED functionality is labelled everywhere.

Endpoints (all token-gated):
  GET  /api/ms/state          full overview (secretaries, missions, jobs, conflicts,
                              approvals, budgets, products, evaluations, reports, estop)
  GET  /api/ms/evidence       evidence ledger (id, dept, mission, kind, sha256, at)
  GET  /api/ms/report/<id>    one consolidated report body
  POST /api/ms/estop          {"action": "raise"|"clear", "reason": "..."}   (operator)
  POST /api/ms/approval       {"id": N, "approve": true|false, "reason": "..."} (operator)
  POST /api/ms/demo           run the §8 synthetic validation into deliverables/evidence
"""

from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import _bootstrap
from .kernel import DEFAULT_PROFILES, Kernel
from .util_ext import canonical_json, sha256_hex, utc_now
from .version import MISSION_ID, SCOPE, __version__

DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"


def _load_token(state_dir: Path) -> str:
    path = state_dir / "operator.token"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_urlsafe(32) + "\n", encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
    return path.read_text(encoding="utf-8").strip()


def _ticking(kernel: Kernel) -> None:
    """Lightweight background loop: deliver bus messages, run queued jobs, idle sweep."""
    import time
    while True:
        time.sleep(2.0)
        try:
            kernel.bus.deliver_pending()
            kernel.tick()
            kernel.governor.idle_sweep()
        except Exception as exc:  # never kill the loop
            try:
                kernel.audit("system", "ms.tick.error", "server", str(exc))
            except Exception:
                pass


def _live_demo(kernel: Kernel) -> None:
    """Submit the §8 synthetic workflow THROUGH this server's kernel so the owner
    can watch it live. Full isolated validation (incl. restart recovery) stays in
    `python -m multisec demo`, which writes the evidence pack."""
    import time
    jobs = [
        ("sec-01", "AQ-SEC01-LIVE-001", "Synthetic API capability evaluation", "api.evaluate",
         {"candidates": [{"provider": "mock-alpha", "model": "alpha-mini", "capability": "summarize", "score": 0.72},
                         {"provider": "mock-beta", "model": "beta-coder", "capability": "summarize", "score": 0.88}]}),
        ("sec-02", "AQ-SEC02-LIVE-001", "SpendGate synthetic acceptance", "product.acceptance",
         {"product": "SpendGate", "passed": True}),
        ("sec-03", "AQ-SEC03-LIVE-001", "QUANTIX synthetic build step", "dev.build",
         {"project": "QUANTIX", "step": 1, "steps": 1}),
        ("sec-04", "AQ-SEC04-LIVE-001", "Synthetic research classification", "info.classify",
         {"title": "Live dashboard research note", "content": "Synthetic research content for the owner dashboard",
          "source": "dashboard-demo", "register_as_idea": True}),
    ]
    submitted = []
    for principal, mid, title, kind, payload in jobs:
        try:
            kernel.submit_mission(principal, mid, title, kind, payload)
            submitted.append(mid)
        except Exception:
            pass  # already ran before (idempotent re-click)
    deadline = time.time() + 120
    while time.time() < deadline:
        with kernel.store.tx() as db:
            done = db.execute("SELECT COUNT(*) c FROM ms_missions WHERE mission_id IN (?,?,?,?)"
                              " AND state='completed'", submitted).fetchone()["c"]
        if done >= 4:
            break
        time.sleep(0.5)
    try:
        kernel.submit_mission("sec-01", "AQ-SEC01-LIVE-002", "Model recommendation (live)",
                              "api.recommend", {"capability": "summarize"})
    except Exception:
        pass
    try:
        kernel.submit_mission("sec-00", "AQ-SEC00-LIVE-001", "Consolidated multi-secretary report (live)",
                              "report.consolidate", {})
    except Exception:
        pass


def serve(state_dir: Path, profiles_path: Path, host: str = "127.0.0.1", port: int = 8739) -> int:
    kernel = Kernel(state_dir, profiles_path)
    token = _load_token(state_dir)
    threading.Thread(target=_ticking, args=(kernel,), daemon=True, name="ms-tick").start()
    style_css = _bootstrap.RC23_HOME / "ui" / "style.css"  # RC2.3 design tokens, wherever the baseline lives
    index_html = (DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")
    extra_css = (DASHBOARD_DIR / "msec.css").read_text(encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = f"AQMultiSec/{__version__}"

        def log_message(self, fmt, *args):  # quiet, evidence goes to the audit chain
            pass

        def _auth(self) -> bool:
            header = self.headers.get("Authorization", "")
            if header == f"Bearer {token}":
                return True
            q = parse_qs(urlparse(self.path).query)
            return q.get("t", [""])[0] == token and token != ""

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _deny(self) -> None:
            self._json(401, {"error": "unauthorized", "hint": "operator token required"})

        def do_GET(self) -> None:  # noqa: N802 (stdlib API)
            path = urlparse(self.path).path
            if path == "/multisec" or path == "/multisec/":
                self._send(200, index_html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/static/style.css":
                self._send(200, style_css.read_bytes(), "text/css") if style_css.exists() else self._send(404, b"", "text/plain")
                return
            if path == "/static/msec.css":
                self._send(200, extra_css.encode("utf-8"), "text/css")
                return
            if path == "/static/app.js":
                self._send(200, app_js.encode("utf-8"), "text/javascript")
                return
            if path == "/healthz":
                self._json(200, {"ok": True, "version": __version__, "scope": SCOPE, "simulated": True})
                return
            if not path.startswith("/api/ms/"):
                self._json(404, {"error": "not found"})
                return
            if not self._auth():
                self._deny()
                return
            if path == "/api/ms/state":
                self._json(200, kernel.overview())
                return
            if path == "/api/ms/evidence":
                self._json(200, {"evidence": kernel.evidence(), "audit_head": kernel.audit_head()})
                return
            if path.startswith("/api/ms/report/"):
                rid = path.rsplit("/", 1)[-1]
                row = kernel.store.one("SELECT * FROM ms_reports WHERE report_id=?", (rid,))
                self._json(200, dict(row) if row else {"error": "unknown report"})
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if not path.startswith("/api/ms/"):
                self._json(404, {"error": "not found"})
                return
            if not self._auth():
                self._deny()
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > 200_000:
                self._json(413, {"error": "body too large"})
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return
            if path == "/api/ms/estop":
                action = body.get("action")
                if action == "raise":
                    out = kernel.emergency_stop("operator", str(body.get("reason", "dashboard")))
                elif action == "clear":
                    out = kernel.emergency_clear("operator")
                else:
                    self._json(400, {"error": "action must be raise|clear"})
                    return
                self._json(200, out)
                return
            if path == "/api/ms/approval":
                try:
                    out = kernel.approvals.decide(int(body["id"]), bool(body.get("approve")), "operator",
                                                  str(body.get("reason", "")))
                    if body.get("approve") and out.get("action") == "knowledge.register":
                        params = json.loads(out["params"])
                        row = kernel.store.one("SELECT entry_id FROM ms_knowledge WHERE approval_id=?",
                                               (int(body["id"]),))
                        if row:
                            kernel.memory.register_knowledge(row["entry_id"], int(body["id"]))
                    self._json(200, out)
                except (KeyError, ValueError, Exception) as exc:
                    self._json(400, {"error": str(exc)})
                return
            if path == "/api/ms/demo":
                threading.Thread(target=_live_demo, args=(kernel,), daemon=True, name="ms-live-demo").start()
                self._json(202, {"started": True,
                                 "note": "synthetic §8 workflow submitted to the live kernel; refresh to watch",
                                 "simulated": True})
                return
            if path == "/api/ms/mission":
                try:
                    mission = kernel.submit_mission(str(body["principal"]), str(body["mission_id"]),
                                                    str(body["title"]), str(body["kind"]),
                                                    body.get("payload", {}), project=str(body.get("project", "")))
                    self._json(200, mission)
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                return
            self._json(404, {"error": "not found"})

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(json.dumps({"serving": f"http://{host}:{port}/multisec", "version": __version__,
                      "mission_id": MISSION_ID, "state_dir": str(state_dir),
                      "token_file": str(state_dir / "operator.token"), "simulated": True}), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        kernel.close()
        httpd.server_close()
    return 0
