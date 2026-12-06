"""Module J backend: local HTTP API + static UI (stdlib http.server).

Security
- Every /api/* request (except the browser event endpoint, which uses its own
  pairing key) requires header `X-AQ-Token` == the per-install operator token
  stored in the state directory (0600). The token is never logged.
- Host header allow-list (DNS-rebinding protection); body size limit; JSON only.
- No endpoint executes shell commands or arbitrary paths. Sensitive actions
  create approvals; execution consumes a single-use approval.

RC2 remote API (module N) - /api/remote/*
- Disabled (404) unless remote.enabled. Never uses the operator token.
- /api/remote/pair is the only unauthenticated endpoint: one-time code shown on the
  desktop (TTL 5 min, attempt-limited, per-client throttle).
- Every other remote call is HMAC-SHA256 signed by the paired device key over
  METHOD, path, timestamp, nonce, session and body hash (X-AQ-Device/-Ts/-Nonce/
  -Session/-Sig); nonces are single-use (replay protection), sessions expire,
  devices can be revoked; scopes + explicit confirmation for sensitive actions.
- Non-loopback binding requires TLS (or an explicit opt-out for a TLS-terminating
  reverse proxy); no debug ports are opened by the Secretary or the browser controller.
"""

from __future__ import annotations

import hmac
import json
import mimetypes
import re
import secrets
import signal
import ssl
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .browser import BrowserError
from .config import ConfigError
from .remote import RemoteError
from .security import (KeyPrivacyError, header_token_ok, key_privacy_remediation, key_privacy_report, load_text_secret,
                       secret_file_problem)
from .util import write_exclusive

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("text/javascript", ".js")


def ensure_operator_token(state_dir: Path) -> str:
    path = Path(state_dir) / "operator.token"
    if not path.exists():
        write_exclusive(path, secrets.token_urlsafe(32).encode(), 0o600)
    # RC2.3 (ARENA-RC2-004a/b): validated bytes, no locale decoding, no strip() of arbitrary content
    return load_text_secret(path)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def make_handler(sec, token: str):
    cfg = sec.cfg["server"]
    allowed_hosts = set(cfg.get("allowed_hosts", []))
    max_body = int(cfg.get("max_body_bytes", 2_000_000))
    browser_origins = set(sec.cfg["browser"].get("allowed_origins", []))
    frame_ancestors = str(cfg.get("frame_ancestors", "'self'"))
    if not re.fullmatch(r"[A-Za-z0-9'*:/.\- ]{1,200}", frame_ancestors):
        raise ValueError("invalid server.frame_ancestors")

    pair_failures: dict[str, list[float]] = {}

    class Handler(BaseHTTPRequestHandler):
        server_version = "AQ-Secretary"
        sys_version = ""

        def log_message(self, fmt, *args):  # never log query strings or headers
            path = urlparse(self.path).path
            print(f"[http] {self.command} {path} -> {args[1] if len(args) > 1 else ''}", flush=True)

        # -- helpers ------------------------------------------------------------
        def _host_ok(self) -> bool:
            if "*" in allowed_hosts:
                return True
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            return host in allowed_hosts

        def _json(self, status: int, body, extra_headers: dict | None = None):
            data = json.dumps(body, default=str, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > max_body:
                raise ApiError(413, "body too large")
            raw = self.rfile.read(n) if n else b"{}"
            try:
                data = json.loads(raw or b"{}")
            except ValueError:
                raise ApiError(400, "invalid JSON") from None
            if not isinstance(data, dict):
                raise ApiError(400, "JSON object expected")
            return data

        def _raw_body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n > max_body:
                raise ApiError(413, "body too large")
            return self.rfile.read(n) if n else b""

        def _remote(self, method: str, path: str):
            raw = self._raw_body() if method == "POST" else b""
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                raise ApiError(400, "invalid JSON") from None
            if not isinstance(body, dict):
                raise ApiError(400, "JSON object expected")
            rem = sec.remote
            try:
                if not rem.enabled:
                    raise RemoteError("not found", 404)
                if path == "/api/remote/pair" and method == "POST":
                    ip = self.client_address[0]
                    fails = [t for t in pair_failures.get(ip, []) if t > time.time() - 900]
                    if len(fails) >= 20:
                        raise RemoteError("too many pairing attempts", 429)
                    try:
                        with sec.lock:
                            res = rem.pair(body.get("code", ""), body.get("device_name", ""))
                    except RemoteError:
                        pair_failures[ip] = fails + [time.time()]
                        raise
                    sec.publish("remote", "security", f"New device paired: {res['device_id']}",
                                body=str(body.get("device_name", ""))[:60])
                    return self._json(200, res)
                if method != "POST":
                    raise RemoteError("not found", 404)
                if path == "/api/remote/session":
                    with sec.lock:
                        dev = rem.verify(method, path, self.headers, raw, require_session=False)
                        return self._json(200, rem.open_session(dev))
                with sec.lock:
                    dev = rem.verify(method, path, self.headers, raw, require_session=True)
                    if path == "/api/remote/session/close":
                        rem.close_session(dev, self.headers.get("X-AQ-Session", ""))
                        return self._json(200, {"closed": True})
                    if path == "/api/remote/call":
                        return self._json(200, {"result": sec.remote_execute(dev, str(body.get("action", "")),
                                                                              body.get("params") or {})})
                    if path == "/api/remote/confirm":
                        action, params = rem.consume_confirmation(dev, str(body.get("confirm_id", "")))
                        return self._json(200, {"result": sec.remote_execute(dev, action, params, confirmed=True)})
                raise RemoteError("not found", 404)
            except RemoteError as exc:
                return self._json(exc.status, {"error": str(exc)})

        def _auth(self):
            supplied = self.headers.get("X-AQ-Token") or ""
            # RC2.3: malformed headers (control bytes, non-ASCII, wrong alphabet/length) are a plain 401;
            # RC2.2 let compare_digest raise TypeError on non-ASCII input (HTTP 400).
            if not header_token_ok(supplied) or not hmac.compare_digest(supplied.encode("ascii"), token.encode("ascii")):
                raise ApiError(401, "operator token required")

        def _static(self, path: str):
            if path in ("/mobile", "/mobile/", "/ui/mobile", "/ui/mobile/"):
                # redirect into the service-worker scope (/ui/mobile/) so the installed PWA is SW-controlled
                self.send_response(302)
                self.send_header("Location", "/ui/mobile/index.html")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            rel = "index.html" if path in ("/", "/ui", "/ui/") else path.removeprefix("/ui/")
            if not re.fullmatch(r"[A-Za-z0-9._\-/]+", rel) or ".." in rel:
                return self._json(404, {"error": "not found"})
            f = (UI_DIR / rel).resolve()
            if UI_DIR.resolve() not in f.parents or not f.is_file():
                return self._json(404, {"error": "not found"})
            data = f.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(str(f))[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
                             " connect-src 'self'; media-src 'self' data:; frame-ancestors " + frame_ancestors)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if rel.endswith("sw.js"):
                self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        # -- dispatch ---------------------------------------------------------------
        def do_OPTIONS(self):
            origin = self.headers.get("Origin")
            if urlparse(self.path).path == "/api/browser/event" and origin in browser_origins:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-AQ-Pairing")
                self.send_header("Vary", "Origin")
                self.end_headers()
            else:
                self.send_response(403)
                self.end_headers()

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def _dispatch(self, method: str):
            try:
                if not self._host_ok():
                    raise ApiError(421, "host not allowed")
                url = urlparse(self.path)
                path = url.path
                if method == "GET" and not path.startswith("/api/"):
                    return self._static(path)
                if path.startswith("/api/remote/"):
                    return self._remote(method, path)
                if path == "/api/browser/event" and method == "POST":
                    origin = self.headers.get("Origin")
                    body = self._body()
                    try:
                        res = sec.browser.handle(origin, self.headers.get("X-AQ-Pairing"), body)
                    except BrowserError as exc:
                        raise ApiError(403, str(exc)) from None
                    hdr = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"} if origin in browser_origins else {}
                    return self._json(200, res, hdr)
                self._auth()
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                body = self._body() if method == "POST" else {}
                with sec.lock:
                    result = route(sec, method, path, query, body)
                return self._json(200, result)
            except ApiError as exc:
                if exc.status == 413:
                    self.close_connection = True
                    return self._json(413, {"error": str(exc)}, {"Connection": "close"})
                return self._json(exc.status, {"error": str(exc)})
            except (ValueError, KeyError, TypeError) as exc:
                return self._json(400, {"error": f"{exc.__class__.__name__}: {exc}"[:300]})
            except Exception as exc:  # fail closed, no stack traces to clients
                name = exc.__class__.__name__
                msg = str(exc)[:300] if name.endswith("Error") else ""
                return self._json(409 if name.endswith("Error") else 500, {"error": f"{name}: {msg}"})

    return Handler


def route(sec, method: str, path: str, q: dict, b: dict):
    parts = [p for p in path.split("/") if p][1:]  # strip 'api'
    op = "operator"
    if method == "GET":
        match parts:
            case ["state"]:
                return sec.state()
            case ["health"]:
                return sec.health()
            case ["agents"]:
                return sec.registry.list()
            case ["agents", aid, "history"]:
                return sec.registry.history(aid)
            case ["missions"]:
                return sec.missions.list()
            case ["missions", mid, "events"]:
                return sec.missions.events_for(mid)
            case ["missions", "divergence"]:
                if sec.readiness.get("state") != "ready":  # RC2.3: would report divergences that recovery removes
                    raise ApiError(503, "unavailable while start-up recovery is running; see /api/health readiness")
                return sec.missions.divergence()
            case ["approvals"]:
                return sec.store.query("SELECT * FROM approvals ORDER BY id DESC LIMIT 200")
            case ["archive"]:
                return sec.archive.items()
            case ["transfers"]:
                return sec.transfers.list()
            case ["qa"]:
                return {"adapter": sec.qa.adapter_status(), "runs": sec.qa.runs(), "assignments": sec.qa.assignments(),
                        "defects": sec.qa.defects(), "pbt": sec.qa.pbt()}
            case ["qa", "gate", product]:
                return sec.qa.release_gate(product)
            case ["notifications"]:
                return sec.notifications.list()
            case ["pet"]:
                return {"current": sec.pet.current(), "history": sec.pet.history(), "theme": sec.pet.theme}
            case ["models"]:
                return {"router": sec.router_view.status(), "intelligence": sec.intel.name,
                        "advice": sec.intel.advise_model("text", sec.router_view)}
            case ["security"]:
                return sec.security_view()
            case ["inventory"]:
                return sec.inventory()
            case ["memory", "outbox"]:
                return {"rows": sec.memory.outbox(), "status": sec.memory.status()}
            case ["memory", "search"]:
                return sec.memory.search(q.get("q", ""), int(q.get("limit", 10)))
            case ["route"]:
                return sec.plan_route(q.get("agent", ""), {"name": q.get("name", ""), "size": int(q.get("size", 0)),
                                                           "classification": q.get("classification", "L1"),
                                                           "direction": q.get("direction", "to-agent")})
            case ["opencode", "status"]:
                return sec.opencode.status()
            # ---- RC2 ----
            case ["ops", "jobs"]:
                return sec.ops.list(q.get("status"))
            case ["ops", "schedules"]:
                return sec.store.query("SELECT * FROM ops_schedules ORDER BY name")
            case ["ops", "resources"]:
                return sec.ops.resources() | {"agents": sec.store.query("SELECT * FROM agent_availability")}
            case ["browser"]:
                return sec.browserctl.view()
            case ["challenges"]:
                return sec.challenges.list(q.get("state"))
            case ["missions", mid, "lanes"]:
                return {"lanes": sec.challenges.lanes(mid), "paused": sec.ops.is_paused(mid)}
            case ["gateway"]:
                return {"history": sec.gateway.history(), "deliveries": sec.gateway.deliveries(), "stats": sec.gateway.stats(),
                        "routes": sec.gateway.routes}
            case ["devices"]:
                return {"enabled": sec.remote.enabled, "devices": sec.remote.devices()}
            case ["apipool"]:
                return sec.apipool.view()
            case ["defects"]:
                return {"defects": sec.defects.list(), "summary": sec.defects.summary()}
            case ["recovery"]:
                return sec.recovery.events()
    else:
        match parts:
            case ["tick"]:
                return sec.tick()
            case ["missions"]:
                return sec.missions.create(b["mission_id"], b["title"], op, b.get("project", ""), b.get("hub_ref", ""))
            case ["missions", mid, "transition"]:
                actor = b.get("as", op)
                if actor != op:
                    raise ApiError(403, "the operator UI acts only as 'operator'; agents report via channels")
                return sec.missions.transition(mid, b["to"], op, b.get("reason", ""), assignee=b.get("assignee"),
                                               reviewer=b.get("reviewer"), claim=b.get("claim"),
                                               evidence=_evidence_from_archive(sec, b.get("evidence_sha256", [])),
                                               expected_version=b.get("expected_version"))
            case ["approvals", aid, "decide"]:
                return sec.approvals.decide(int(aid), bool(b["approve"]), op, b.get("reason", ""))
            case ["notifications", nid, "ack"]:
                sec.notifications.ack(int(nid))
                return {"ok": True}
            case ["pet", "ack"]:
                return {"acknowledged": sec.pet.acknowledge(b.get("state"))}
            case ["archive", "scan"]:
                return sec.archive.scan_inbox()
            case ["archive", "outbox"]:
                return sec.archive.prepare_outbox(b["mission_id"], b["sha256"], b.get("note", ""))
            case ["transfers"]:
                return sec.transfers.request(b["sha256"], b["route"], b["destination"], op)
            case ["transfers", "process"]:
                return sec.transfers.process()
            case ["transfers", tid, "manual-readback"]:
                return sec.transfers.record_manual_readback(int(tid), b["remote_id"], b["md5"], int(b["size"]), op)
            case ["transfers", tid, "requeue"]:
                return sec.transfers.requeue(int(tid), op)
            case ["memory", "outbox", "requeue"]:
                ids = b.get("ids")
                if ids is not None and (not isinstance(ids, list) or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids)):
                    raise ApiError(400, "ids must be a list of integers")
                return sec.memory.requeue(op, ids)
            case ["qa", "run-request"]:
                return {"approval_id": sec.qa.request_run(op, b["policy"], b["target"], b["test_profile"], b["agent"],
                                                          b["run_id"])}
            case ["qa", "run-execute"]:
                return sec.qa.execute_approved(int(b["approval_id"]))
            case ["qa", "defects"]:
                return sec.qa.upsert_defect(b, op)
            case ["opencode", "allocate"]:
                return sec.opencode.allocate(b["idem_key"], b.get("mission_id"))
            case ["opencode", "propose"]:
                return sec.opencode.propose_enqueue(b["idem_key"], b["operation"], b["classification"], op,
                                                    b.get("mission_id"))
            case ["opencode", "execute"]:
                return sec.opencode.execute_approved(int(b["approval_id"]))
            case ["agents", aid, "status"]:
                ev = None
                if b.get("evidence_sha256"):
                    item = sec.store.one("SELECT sha256, name FROM archive_items WHERE sha256=? AND status='stored'",
                                         (b["evidence_sha256"],))
                    if not item:
                        raise ApiError(400, "evidence must be a stored archive item")
                    ev = {"kind": "file", "sha256": item["sha256"], "ref": item["name"], "computed_by_secretary": True}
                return sec.registry.set_status(aid, b["status"], op, ev)
            case ["intel", "summarize"]:
                return sec.intel.summarize(b.get("text", ""))
            # ---- RC2 ----
            case ["ops", "enqueue"]:
                return sec.ops.enqueue(b["kind"], b.get("payload", {}), op, b["idem_key"], b.get("mission_id"),
                                       b.get("agent_id"), provider=b.get("provider"), cost_units=float(b.get("cost_units", 0)),
                                       approval_id=b.get("approval_id"), irreversible=b.get("irreversible"))
            case ["ops", "run-once"]:
                return sec.ops.run_once()
            case ["ops", "jobs", jid, "resolve"]:
                return sec.ops.resolve_unknown(int(jid), b["outcome"], op, b.get("note", ""))
            case ["ops", "jobs", jid, "cancel"]:
                return sec.ops.cancel(int(jid), op)
            case ["ops", "schedules"]:
                return sec.ops.add_schedule(b["name"], b["kind"], b.get("payload", {}), op, b.get("interval_seconds"),
                                            b.get("daily_at"))
            case ["agents", aid, "availability"]:
                sec.ops.set_agent_available(aid, bool(b["available"]), b.get("reason", "operator"))
                return {"agent_id": aid, "available": bool(b["available"])}
            case ["missions", mid, "pause"]:
                return sec.ops.pause_mission(mid, op, b.get("reason", ""))
            case ["missions", mid, "resume"]:
                return sec.ops.resume_mission(mid, op)
            case ["browser", "sessions"]:
                return sec.browserctl.open_session(b["profile"], op, b.get("mission_id"), bool(b.get("manual_auth")))
            case ["browser", "sessions", sid, "act"]:
                return sec.browserctl.act(sid, op, b["action"], b.get("args", {}), b.get("step_key"))
            case ["browser", "sessions", sid, "close"]:
                return sec.browserctl.close_session(sid, op)
            case ["browser", "sessions", sid, "recheck"]:
                return sec.browserctl.recheck(sid, op)
            case ["browser", "sessions", sid, "screenshot"]:
                return sec.browserctl.screenshot(sid, op)
            case ["browser", "sessions", sid, "manual-auth", "begin"]:
                return sec.browserctl.begin_manual_auth(sid, op)
            case ["browser", "sessions", sid, "manual-auth", "end"]:
                return sec.browserctl.end_manual_auth(sid, op)
            case ["browser", "steps", key, "resolve"]:
                return sec.browserctl.resolve_step(key, b["outcome"], op)
            case ["browser", "estop"]:
                return sec.browserctl.estop(op, b.get("reason", "operator emergency stop"))
            case ["browser", "estop", "clear"]:
                return sec.browserctl.clear_estop(op)
            case ["gateway", "test"]:
                return sec.publish("secretary", b.get("kind", "info"), b.get("title", "Test notification"),
                                   priority=b.get("priority"))
            case ["devices", "pairing"]:
                if not sec.remote.enabled:
                    raise ApiError(409, "remote access is disabled (remote.enabled=false)")
                return sec.remote.create_pairing(op, b.get("scopes"))
            case ["devices", did, "revoke"]:
                return sec.remote.revoke(did, op)
            case ["apipool", "import"]:
                return sec.apipool.import_pool_results(b, op)
            case ["defects"]:
                return sec.defects.report(b, op, b.get("source", "operator"))
            case ["defects", "import"]:
                return sec.defects.import_report(b, op, b.get("source", "opencode"))
            case ["defects", did, "update"]:
                fields = {k: b[k] for k in ("root_cause", "proposed_correction", "regression_tests", "raw_evidence", "scope",
                                            "severity", "verified_by") if k in b}
                return sec.defects.update(did, op, b.get("to"), b.get("note", ""), **fields)
            case ["recovery", "run"]:
                return sec.recovery.run("manual")
    raise ApiError(404, "unknown endpoint")


def _evidence_from_archive(sec, shas: list[str]) -> list[dict]:
    out = []
    for sha in shas or []:
        item = sec.store.one("SELECT sha256, name, store_path FROM archive_items WHERE sha256=? AND status='stored'", (sha,))
        if not item:
            raise ApiError(400, "evidence must reference stored (verified-hash) archive items")
        out.append({"sha256": item["sha256"], "name": item["name"], "computed_by_secretary": True})
    return out


def key_files(sec) -> list:
    """Authentication material that must be private to the operator account."""
    return [sec.state_dir / "operator.token", sec.browser.key_path, sec.remote.master_path]


def _console_safe(text: str) -> str:
    enc = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        text.encode(enc)
        return text
    except (UnicodeEncodeError, LookupError):
        return text.encode("ascii", errors="backslashreplace").decode("ascii")


def serve(sec, host: str | None = None, port: int | None = None, tick_seconds: float = 5.0, ready=None):
    host = host or sec.cfg["server"]["host"]
    port = sec.cfg["server"]["port"] if port is None else port
    tls = sec.cfg.get("tls", {})
    tls_on = bool(tls.get("cert_file")) and bool(tls.get("key_file"))
    if host not in ("127.0.0.1", "localhost", "::1") and not tls_on \
            and not sec.cfg["server"].get("allow_plain_http_non_loopback", False):
        raise ConfigError("non-loopback bind requires TLS (tls.cert_file/key_file) - see docs/REMOTE-ACCESS.md")
    # RC2.2 (ARENA-RC2-004): fail closed on empty/truncated key files BEFORE loading them; an
    # empty operator.token made RC2.1 accept requests without any token.
    broken = {str(k): secret_file_problem(k) for k in key_files(sec) if secret_file_problem(k)}
    if broken:
        raise KeyPrivacyError(json.dumps({"error": "key files are empty or truncated or malformed", "files": broken,
                                          "remediation": "Stop, delete the listed file(s) and start again; new keys"
                                                         " are generated (re-enter the operator token; re-pair devices"
                                                         " / browser bridge as applicable)."}, ensure_ascii=True))
    token = ensure_operator_token(sec.state_dir)
    if len(token) < 32:  # defence in depth: never serve with a short token
        raise KeyPrivacyError(json.dumps({"error": "operator token is empty or truncated"}, ensure_ascii=True))
    exposed = key_privacy_report(key_files(sec), cfg=sec.cfg)
    if exposed:  # RC2.1 (OPENCODE-RC1-009): never serve with exposed authentication keys
        raise KeyPrivacyError(json.dumps({"error": "key files are not private", "files": exposed,
                                          "remediation": key_privacy_remediation(sec.state_dir)}, ensure_ascii=True))
    httpd = ThreadingHTTPServer((host, port), make_handler(sec, token))
    httpd.daemon_threads = True
    scheme = "http"
    if tls_on:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(sec.r(tls["cert_file"]), sec.r(tls["key_file"]))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    sec.ops.start()
    stop = threading.Event()

    def ticker():
        while not stop.wait(tick_seconds):
            try:
                sec.tick()
            except Exception as exc:
                print(f"[tick] {exc.__class__.__name__}", flush=True)

    threading.Thread(target=ticker, daemon=True).start()

    def shutdown(*_):
        stop.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    for sig in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, sig):
            try:
                signal.signal(getattr(signal, sig), shutdown)
            except ValueError:
                pass  # not in main thread (tests)
    # RC2.1 (OPENCODE-RC1-011 / W-MINOR-02): legacy Windows consoles (cp1252...) cannot encode
    # e.g. a Persian state path; escape only the diagnostic text. HTTP JSON stays UTF-8.
    state_display = _console_safe(str(sec.state_dir))
    token_display = _console_safe(str(sec.state_dir / "operator.token"))
    print(f"AQ-Secretary listening on {scheme}://{host}:{httpd.server_address[1]}/  (state: {state_display})", flush=True)
    print(f"Open the UI and enter the operator token from: {token_display}", flush=True)
    if ready:
        ready(httpd)
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        stop.set()
        httpd.server_close()
        sec.shutdown()
        print("AQ-Secretary stopped cleanly.", flush=True)
