"""Module K: Dedicated Browser Controller on Microsoft Playwright MCP (no custom browser engine).

Each session = one `@playwright/mcp` child process over stdio (never a TCP/CDP port)
with a dedicated persistent profile directory (one profile = one agent configuration).
Tabs inside a session are managed with the MCP `browser_tabs` tool.

Every call passes the Secretary policy gate first (Playwright's own --allowed-origins
is explicitly "not a security boundary", so it is not relied upon):
  emergency stop -> session state -> principal/agent binding -> mission paused ->
  action allow-list (per profile) -> per-action checks (URL scheme + domain allow-list +
  denied services, no credentials typed, uploads only of stored archive items with a
  single-use 'browser.upload' approval) -> step idempotency for submit-type actions.
After every call: landing URL re-checked (redirects!), challenge detection (module L),
mission status markers, downloads verified (SHA-256, size, inside work dir) and
ingested through the Archive Manager (quarantine rules apply). Every decision is
written to browser_actions + the hash-chained audit log; page snapshots are kept as
local evidence files (never overwritten).

Never exposed: browser_evaluate / browser_run_code_unsafe / network replay tools,
DevTools capabilities, --port/--host/--cdp-endpoint/--extension.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from .challenge import detect
from .config import resolve
from .mcp_stdio import MCPError, MCPStdioClient
from .security import audit_append, find_secrets
from .util import copy_exclusive, hash_file, is_within, safe_name, sha256_bytes, utc_now, write_exclusive

ACTION_TOOL = {
    "navigate": "browser_navigate", "back": "browser_navigate_back", "snapshot": "browser_snapshot",
    "click": "browser_click", "type": "browser_type", "fill_form": "browser_fill_form",
    "select": "browser_select_option", "press_key": "browser_press_key", "wait_for": "browser_wait_for",
    "tabs": "browser_tabs", "upload": "browser_file_upload", "screenshot": "browser_take_screenshot",
    "handle_dialog": "browser_handle_dialog",
}
SUBMIT_CLASS = {"click", "fill_form", "select", "press_key", "upload", "handle_dialog"}
READ_ONLY = {"snapshot", "screenshot", "wait_for"}
FORBIDDEN_TOOLS = {"browser_evaluate", "browser_run_code_unsafe", "browser_network_request", "browser_drag", "browser_drop"}
FORBIDDEN_ARGS = ("--port", "--host", "--cdp-endpoint", "--extension", "--endpoint", "--remote-debugging",
                  "--caps", "--allow-unrestricted-file-access", "--allowed-hosts")
ACTIVE_STATES = {"active"}
PAGE_URL_RE = re.compile(r"^- Page URL: (\S+)", re.M)
PAGE_TITLE_RE = re.compile(r"^- Page Title: (.*)$", re.M)
SNAP_LINK_RE = re.compile(r"\[Snapshot\]\(\./([A-Za-z0-9._\-]+\.yml)\)")
DOWNLOAD_RE = re.compile(r'Downloaded file (.+?) to "(.+?)"')
PARTIAL_SUFFIXES = (".crdownload", ".part", ".download", ".tmp")


class BrowserPolicyError(Exception):
    pass


def host_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


def url_decision(url: str, allowed: list[str], denied: list[str], permitted: list[str]) -> tuple[bool, str]:
    try:
        u = urlparse(url)
    except ValueError:
        return False, "unparseable URL"
    if u.scheme not in ("http", "https"):
        return False, f"scheme '{u.scheme}' not allowed"
    if u.username or u.password:
        return False, "credentials in URL are not allowed"
    host = (u.hostname or "").lower()
    if not host:
        return False, "no host"
    netloc = u.netloc.lower()
    if any(host_matches(host, d) for d in denied) and not any(host_matches(host, p) for p in permitted):
        return False, f"{host}: service has not permitted automation (denied by default)"
    if any(host_matches(host, a) or netloc == a.lower() for a in allowed):
        return True, "allowed"
    return False, f"{host} is not on this profile's domain allow-list"


class BrowserController:
    def __init__(self, store, cfg: dict, permissions, approvals, archive, challenges, publish,
                 paused=lambda mission_id: False, transport_factory=None):
        self.store = store
        self.full_cfg = cfg
        self.cfg = cfg["browser_controller"]
        self.enabled = bool(self.cfg["enabled"])
        self.permissions = permissions
        self.approvals = approvals
        self.archive = archive
        self.challenges = challenges
        self.publish = publish
        self.paused = paused
        self.profiles_dir = Path(self.cfg["profiles_dir"])
        self.work_dir = Path(self.cfg["work_dir"])
        self.evidence_dir = Path(self.cfg["evidence_dir"])
        self.transport_factory = transport_factory or self._real_transport
        self.clients: dict[str, object] = {}
        self.locks: dict[str, threading.Lock] = {}
        self._glock = threading.RLock()
        for name, p in self.cfg.get("profiles", {}).items():
            self._validate_profile(name, p)
        for a in list(self.cfg.get("launch_args", [])) + list(self.cfg.get("mcp_command", [])):
            if any(str(a).startswith(f) for f in FORBIDDEN_ARGS):
                raise BrowserPolicyError(f"forbidden browser/MCP argument: {a}")

    # -- configuration -------------------------------------------------------------------
    @staticmethod
    def _validate_profile(name: str, p: dict) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,40}", name):
            raise BrowserPolicyError(f"invalid profile name {name}")
        if not p.get("agent"):
            raise BrowserPolicyError(f"profile {name}: agent required")
        bad = set(p.get("allowed_actions", [])) - set(ACTION_TOOL)
        if bad:
            raise BrowserPolicyError(f"profile {name}: unknown actions {sorted(bad)}")
        for d in p.get("allowed_domains", []):
            if "*" in d.replace("*.", "", 1) or "/" in d:
                raise BrowserPolicyError(f"profile {name}: invalid domain pattern {d}")
        for k, pats in (p.get("status_markers") or {}).items():
            if k not in ("completed", "failed", "running", "waiting"):
                raise BrowserPolicyError("status marker keys: completed, failed, running, waiting")
            for rx in pats:
                re.compile(rx)

    def profile(self, name: str) -> dict:
        p = self.cfg.get("profiles", {}).get(name)
        if not p:
            raise BrowserPolicyError("unknown browser profile")
        return p

    def _command(self) -> list[str]:
        """Script paths in mcp_command (e.g. tools/browser/.../cli.js) are resolved against the install
        root - the MCP process itself runs with the per-session work directory as cwd."""
        out = []
        for i, a in enumerate(self.cfg["mcp_command"]):
            a = str(a)
            if i > 0 and not a.startswith("-") and a.lower().endswith((".js", ".mjs", ".cjs")) and not os.path.isabs(a):
                a = str(resolve(self.full_cfg, a))
            out.append(a)
        return out

    def _argv(self, profile: str, work: Path, headless: bool) -> list[str]:
        argv = self._command() + ["--user-data-dir", str(self.profiles_dir / profile),
                                                 "--output-dir", str(work)]
        if headless:
            argv.append("--headless")
        if self.cfg.get("browser"):
            argv += ["--browser", str(self.cfg["browser"])]
        launch = {"args": list(self.cfg.get("launch_args", [])), "headless": bool(headless)}
        if self.cfg.get("executable_path"):
            launch["executablePath"] = str(self.cfg["executable_path"])
        cfg_path = work / "mcp-config.json"
        cfg_path.write_text(json.dumps({"browser": {"launchOptions": launch}}), encoding="utf-8")
        argv += ["--config", str(cfg_path), "--timeout-action", "15000", "--timeout-navigation", "45000"]
        return argv

    def _real_transport(self, profile: str, work: Path, headless: bool):
        env = dict(os.environ)
        env.update({str(k): str(v) for k, v in (self.cfg.get("env") or {}).items()})
        return MCPStdioClient(self._argv(profile, work, headless), env=env, cwd=str(work),
                              timeout=float(self.cfg["call_timeout_seconds"]), stderr_path=str(work / "mcp-stderr.log"))

    # -- emergency stop ------------------------------------------------------------------
    def estop_active(self) -> bool:
        return self.store.meta_get("browser_estop", "0") == "1"

    def estop(self, actor: str, reason: str = "") -> dict:
        self.store.meta_set("browser_estop", "1")
        killed = []
        with self._glock:
            for sid, client in list(self.clients.items()):
                try:
                    client.kill()
                except Exception:
                    pass
                killed.append(sid)
                self.clients.pop(sid, None)
        with self.store.tx() as db:
            db.execute("UPDATE browser_sessions SET state='stopped', pid=NULL, updated_at=? WHERE state NOT IN ('closed','stopped')",
                       (utc_now(),))
            db.execute("UPDATE browser_steps SET state='unknown', updated_at=? WHERE state='started'", (utc_now(),))
            db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                       ("emergency-stop", "critical", json.dumps({"by": actor, "reason": reason[:200]}), utc_now()))
            audit_append(db, actor, "browser.estop", "", {"killed": killed, "reason": reason[:200]})
        self.publish("browser", "estop", f"EMERGENCY STOP by {actor}: all browser automation halted", body=reason,
                     priority="critical")
        return {"estop": True, "killed_sessions": killed}

    def clear_estop(self, actor: str) -> dict:
        if actor != "operator":
            raise BrowserPolicyError("only the local operator can clear the emergency stop")
        self.store.meta_set("browser_estop", "0")
        with self.store.tx() as db:
            audit_append(db, actor, "browser.estop.clear", "", {})
        self.publish("browser", "info", "Emergency stop cleared by operator")
        return {"estop": False}

    # -- sessions ---------------------------------------------------------------------------
    def _authz(self, actor: str, profile: dict) -> None:
        if actor in ("operator", "system"):
            if not self.permissions.allowed(actor, "browser.control"):
                raise BrowserPolicyError(f"{actor} not permitted: browser.control")
            return
        if not self.permissions.allowed(actor, "browser.control"):
            raise BrowserPolicyError(f"{actor} not permitted: browser.control")
        if profile["agent"] != actor:
            raise BrowserPolicyError("profile belongs to a different agent")

    def open_session(self, profile_name: str, actor: str, mission_id: str | None = None, manual_auth: bool = False) -> dict:
        if not self.enabled:
            raise BrowserPolicyError("browser controller disabled (browser_controller.enabled=false)")
        if self.estop_active():
            raise BrowserPolicyError("emergency stop active")
        prof = self.profile(profile_name)
        self._authz(actor, prof)
        with self._glock:
            live = self.store.one("SELECT * FROM browser_sessions WHERE profile=? AND state NOT IN ('closed','stopped','crashed')",
                                  (profile_name,))
            if live and live["session_id"] in self.clients:
                return live | {"existing": True}
            sid = "bs-" + secrets.token_hex(6)
            work = self.work_dir / sid
            work.mkdir(parents=True, exist_ok=True)
            (self.profiles_dir / profile_name).mkdir(parents=True, exist_ok=True)
            headless = False if manual_auth else bool(prof.get("headless", self.cfg.get("headless", True)))
            client = self.transport_factory(profile_name, work, headless)
            client.start()
            self.clients[sid] = client
            self.locks[sid] = threading.Lock()
            state = "manual-auth" if manual_auth else "active"
            with self.store.tx() as db:
                db.execute("INSERT INTO browser_sessions (session_id, profile, agent_id, mission_id, state, pid, created_at,"
                           " updated_at) VALUES (?,?,?,?,?,?,?,?)",
                           (sid, profile_name, prof["agent"], mission_id, state, getattr(getattr(client, "proc", None), "pid", None),
                            utc_now(), utc_now()))
                audit_append(db, actor, "browser.session.open", sid, {"profile": profile_name, "mission": mission_id,
                                                                     "headless": headless})
        if manual_auth:
            self.publish("browser", "human-required", f"Manual sign-in requested for profile {profile_name}",
                         body="Sign in yourself in the dedicated browser window, then confirm 'authentication complete'. "
                              "The Secretary never types credentials.", mission_id=mission_id)
        return self.session(sid)

    def session(self, sid: str) -> dict:
        r = self.store.one("SELECT * FROM browser_sessions WHERE session_id=?", (sid,))
        if not r:
            raise BrowserPolicyError("unknown session")
        r["alive"] = bool(self.clients.get(sid) and self.clients[sid].alive())
        return r

    def sessions(self) -> list[dict]:
        return [self.session(r["session_id"]) for r in self.store.query("SELECT session_id FROM browser_sessions ORDER BY created_at DESC LIMIT 100")]

    def _set_session(self, sid: str, **fields) -> None:
        fields["updated_at"] = utc_now()
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.store.tx() as db:
            db.execute(f"UPDATE browser_sessions SET {cols} WHERE session_id=?", (*fields.values(), sid))

    def close_session(self, sid: str, actor: str) -> dict:
        s = self.session(sid)
        if actor not in ("operator", "system") and actor != s["agent_id"]:
            raise BrowserPolicyError("not permitted")
        client = self.clients.pop(sid, None)
        if client:
            client.close()
        self._set_session(sid, state="closed", pid=None)
        with self.store.tx() as db:
            audit_append(db, actor, "browser.session.close", sid, {})
        return self.session(sid)

    # -- manual authentication ------------------------------------------------------------------
    def begin_manual_auth(self, sid: str, actor: str) -> dict:
        s = self.session(sid)
        if actor != "operator":
            raise BrowserPolicyError("manual authentication is started by the operator")
        client = self.clients.pop(sid, None)
        if client:
            client.close()
        work = self.work_dir / sid
        client = self.transport_factory(s["profile"], work, False)  # headed: the owner signs in personally
        client.start()
        self.clients[sid] = client
        self._set_session(sid, state="manual-auth")
        with self.store.tx() as db:
            audit_append(db, actor, "browser.manual-auth.begin", sid, {})
        self.publish("browser", "human-required", f"Sign in manually in profile {s['profile']} (headed window)",
                     mission_id=s["mission_id"])
        return self.session(sid)

    def end_manual_auth(self, sid: str, actor: str) -> dict:
        s = self.session(sid)
        if actor != "operator" or s["state"] != "manual-auth":
            raise BrowserPolicyError("only the operator can confirm manual authentication")
        prof = self.profile(s["profile"])
        client = self.clients.pop(sid, None)
        if client:
            client.close()
        client = self.transport_factory(s["profile"], self.work_dir / sid, bool(prof.get("headless", self.cfg.get("headless", True))))
        client.start()
        self.clients[sid] = client
        self._set_session(sid, state="active")
        with self.store.tx() as db:
            audit_append(db, actor, "browser.manual-auth.end", sid, {})
        if s["last_url"]:
            ok, _ = url_decision(s["last_url"], prof.get("allowed_domains", []), self.cfg["denied_domains"],
                                 self.cfg["automation_permitted_services"])
            if ok:
                self.act(sid, "system", "navigate", {"url": s["last_url"]})
        return self.session(sid)

    # -- the policy-gated action entry point ------------------------------------------------------
    def act(self, sid: str, actor: str, action: str, args: dict | None = None, step_key: str | None = None) -> dict:
        args = dict(args or {})
        s = self.session(sid)
        prof = self.profile(s["profile"])
        try:
            self._gate(s, prof, actor, action, args, step_key)
        except BrowserPolicyError as exc:
            self._record(sid, actor, action, args, "deny", str(exc))
            raise
        if step_key and action in SUBMIT_CLASS:
            prev = self.store.one("SELECT * FROM browser_steps WHERE step_key=?", (step_key,))
            if prev and prev["state"] == "succeeded":
                self._record(sid, actor, action, args, "skip", "step already succeeded (duplicate prevented)")
                return {"duplicate": True, "step_key": step_key, "state": "succeeded"}
            with self.store.tx() as db:
                db.execute("INSERT INTO browser_steps (step_key, session_id, mission_id, action, state, at, updated_at)"
                           " VALUES (?,?,?,?,?,?,?)", (step_key, sid, s["mission_id"], action, "started", utc_now(), utc_now()))
        tool_args = self._tool_args(sid, action, args)
        lock = self.locks.setdefault(sid, threading.Lock())
        with lock:
            client = self.clients.get(sid)
            try:
                if not client or not client.alive():
                    raise MCPError("browser session process not running")
                res = client.call_tool(ACTION_TOOL[action], tool_args)
            except MCPError as exc:
                if step_key and action in SUBMIT_CLASS:
                    self._step(step_key, "unknown", str(exc))
                if not client or not client.alive():
                    self._set_session(sid, state="crashed", pid=None)
                    self.publish("browser", "disconnect", f"browser session {sid} lost ({s['profile']})", mission_id=s["mission_id"])
                self._record(sid, actor, action, args, "error", str(exc)[:200])
                raise
        return self._after(s, prof, actor, action, args, step_key, res)

    def _gate(self, s, prof, actor, action, args, step_key) -> None:
        if not self.enabled:
            raise BrowserPolicyError("browser controller disabled")
        if self.estop_active():
            raise BrowserPolicyError("emergency stop active")
        if s["state"] not in ACTIVE_STATES:
            if not (s["state"] == "challenge" and action in READ_ONLY):
                raise BrowserPolicyError(f"session is {s['state']}; automation paused")
        self._authz(actor, prof)
        if s["mission_id"] and self.paused(s["mission_id"]) and action not in READ_ONLY:
            raise BrowserPolicyError("mission is paused")
        if action not in ACTION_TOOL or ACTION_TOOL[action] in FORBIDDEN_TOOLS:
            raise BrowserPolicyError("unknown or forbidden action")
        allowed_actions = set(prof.get("allowed_actions", [])) | ({"snapshot"} if actor == "system" else set())
        if action not in allowed_actions:
            raise BrowserPolicyError(f"action '{action}' not allowed for profile {s['profile']}")
        if action in SUBMIT_CLASS and not step_key:
            raise BrowserPolicyError("submit-type actions need a step_key (duplicate-submission protection)")
        dom = (prof.get("allowed_domains", []), self.cfg["denied_domains"], self.cfg["automation_permitted_services"])
        if action == "navigate" or (action == "tabs" and args.get("url")):
            ok, why = url_decision(str(args.get("url", "")), *dom)
            if not ok:
                raise BrowserPolicyError(why)
        if action == "tabs" and args.get("action") not in ("list", "new", "select", "close"):
            raise BrowserPolicyError("invalid tabs action")
        texts = []
        if action == "type":
            texts.append(str(args.get("text", "")))
            if args.get("submit") and not step_key:
                raise BrowserPolicyError("type with submit needs a step_key")
        if action == "fill_form":
            for f in args.get("fields", []):
                texts.append(str(f.get("value", "")))
                if re.search(r"(?i)pass(word|code)|secret|otp|2fa", str(f.get("name", "")) + str(f.get("element", ""))):
                    raise BrowserPolicyError("credential fields are filled manually by the owner (manual authentication)")
        if action in ("type", "click", "select") and re.search(r"(?i)pass(word|code)|one-time|otp", str(args.get("element", ""))) \
                and action == "type":
            raise BrowserPolicyError("credential fields are filled manually by the owner (manual authentication)")
        if any(find_secrets(t) for t in texts):
            raise BrowserPolicyError("refusing to type credential-like text")
        if action == "upload":
            if not args.get("approval_id") or not args.get("sha256"):
                raise BrowserPolicyError("upload needs sha256 of a stored archive item and an approved 'browser.upload' approval")
            item = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (args["sha256"],))
            if not item:
                raise BrowserPolicyError("upload source must be a stored (verified) archive item")
            appr = self.approvals.get(int(args["approval_id"]))
            if not appr or appr["action"] != "browser.upload" or appr["state"] != "approved" or appr["consumed"]:
                raise BrowserPolicyError("no valid browser.upload approval")
            params = json.loads(appr["params"])
            if params.get("sha256") != args["sha256"] or params.get("session_id") not in (None, s["session_id"]):
                raise BrowserPolicyError("approval does not cover this file/session")

    def _tool_args(self, sid: str, action: str, args: dict) -> dict:
        if action == "navigate":
            return {"url": args["url"]}
        if action in ("click", "select", "type"):
            out = {"element": str(args.get("element", ""))[:200], "target": str(args["target"])[:300]}
            if action == "type":
                out.update(text=str(args["text"]), submit=bool(args.get("submit", False)))
            if action == "select":
                out["values"] = [str(v) for v in args.get("values", [])]
            return out
        if action == "fill_form":
            return {"fields": args["fields"]}
        if action == "press_key":
            return {"key": str(args["key"])[:40]}
        if action == "wait_for":
            out = {k: args[k] for k in ("text", "textGone") if k in args}
            out["time"] = min(30, float(args.get("time", 10)))
            return out
        if action == "tabs":
            return {k: args[k] for k in ("action", "index", "url") if k in args}
        if action == "handle_dialog":
            return {"accept": bool(args.get("accept", False))}
        if action == "upload":
            item = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (args["sha256"],))
            self.approvals.consume(int(args["approval_id"]), "browser.upload")
            staged = self.work_dir / sid / "uploads" / f"{secrets.token_hex(4)}-{safe_name(item['name'])}"
            sha, _ = copy_exclusive(Path(item["store_path"]), staged)
            if sha != item["sha256"]:
                raise BrowserPolicyError("staged upload hash mismatch")
            return {"paths": [str(staged)]}
        return {}

    def _after(self, s, prof, actor, action, args, step_key, res) -> dict:
        sid = s["session_id"]
        text = res.get("text", "")
        url = (PAGE_URL_RE.search(text) or [None, None])[1] or s["last_url"]
        title = (PAGE_TITLE_RE.search(text) or [None, ""])[1]
        snapshot_text, evidence = self._snapshot_text(sid, text, action)
        out = {"session_id": sid, "action": action, "is_error": res.get("is_error", False), "page_url": url, "title": title}
        if step_key and action in SUBMIT_CLASS:
            self._step(step_key, "failed" if res.get("is_error") else "succeeded", text[:300] if res.get("is_error") else "")
        # 1) redirect / landing check
        if url and url != "about:blank":
            ok, why = url_decision(url, prof.get("allowed_domains", []), self.cfg["denied_domains"],
                                   self.cfg["automation_permitted_services"])
            if not ok:
                self._set_session(sid, state="violation", last_url=url)
                try:
                    self.clients[sid].call_tool("browser_navigate", {"url": "about:blank"})
                except Exception:
                    pass
                with self.store.tx() as db:
                    db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                               ("browser-off-allowlist", "high", json.dumps({"session": sid, "reason": why}), utc_now()))
                self.publish("security", "security", f"Browser left its allow-list ({why}); session halted",
                             mission_id=s["mission_id"], priority="high")
                self._record(sid, actor, action, args, "halt", why, url, text, evidence)
                return out | {"halted": True, "reason": why}
            self._set_session(sid, last_url=url)
        # 2) challenge detection (module L)
        det = detect(snapshot_text or text, url or "", title or "")
        out["challenge"] = det
        if det["kind"] != "none":
            site = self.challenges.test_site_for(url or "", det.get("vendor"))
            if site and action != "snapshot-recheck":
                c = self.challenges.open(sid, s["mission_id"], det, url or "", mode="owner-test-key")
                out["challenge_id"] = c["id"]
                out["auto_test_challenge"] = self._auto_test(sid, c, site)
            else:
                if step_key and action in SUBMIT_CLASS:
                    # outcome of the submit is now unknown: never re-submit automatically
                    self._step(step_key, "unknown", f"challenge after submit: {det['kind']}")
                self._set_session(sid, state="challenge")
                c = self.challenges.open(sid, s["mission_id"], det, url or "")
                out["challenge_id"] = c["id"]
        # 3) mission status markers (browser-observed, unverified)
        status = self._markers(prof, snapshot_text or text)
        if status:
            out["observed_status"] = status
            self.challenges.set_lane(s["mission_id"], "browser", f"observed-{status}", f"marker on {urlparse(url or '').netloc}")
            if status in ("completed", "failed"):
                self.publish("browser", "mission-completed" if status == "completed" else "error",
                             f"{s['mission_id'] or sid}: browser shows '{status}' (observed, not verified)",
                             mission_id=s["mission_id"], dedupe_key=f"browser-status|{sid}|{status}")
        # 4) downloads
        downloads = [self._ingest_download(s, name, rel, url) for name, rel in DOWNLOAD_RE.findall(text)]
        if downloads:
            out["downloads"] = downloads
        if res.get("images"):
            out["images"] = res["images"][:1]
        self._record(sid, actor, action, args, "allow", "", url, text, evidence)
        return out

    def _snapshot_text(self, sid: str, text: str, action: str) -> tuple[str, str | None]:
        work = self.work_dir / sid
        m = SNAP_LINK_RE.search(text)
        snap = ""
        if m:
            p = work / m.group(1)
            for _ in range(10):
                if p.is_file() and p.stat().st_size > 0:
                    break
                time.sleep(0.05)
            if p.is_file():
                snap = p.read_text(encoding="utf-8", errors="replace")[:500_000]
        elif "```yaml" in text:
            snap = text
        if not snap:
            return "", None
        n = self.store.one("SELECT COUNT(*) n FROM browser_actions WHERE session_id=?", (sid,))["n"] + 1
        ev = self.evidence_dir / sid / f"{n:05d}-{action}-{sha256_bytes(snap.encode())[:12]}.yml"
        try:
            write_exclusive(ev, snap.encode("utf-8"), 0o600)
        except FileExistsError:
            pass
        return snap, str(ev)

    @staticmethod
    def _markers(prof: dict, text: str) -> str | None:
        for status in ("failed", "completed", "waiting", "running"):
            for rx in (prof.get("status_markers") or {}).get(status, []):
                if re.search(rx, text or ""):
                    return status
        return None

    def _auto_test(self, sid: str, challenge: dict, site: dict) -> dict:
        """Owner-controlled site with an official always-pass test key: one ordinary click, then re-check."""
        client = self.clients[sid]
        r1 = client.call_tool("browser_click", {"element": "test challenge widget", "target": site["widget_target"]})
        r2 = client.call_tool("browser_snapshot", {})
        det = detect(r2.get("text", ""), site["host"], "")
        resolved = self.challenges.resolve(challenge["id"], "system", det)
        self._record(sid, "system", "auto-test-challenge", {"vendor": site["vendor"]}, "allow",
                     "official test key on owner-controlled site", None, r1.get("text", "") + r2.get("text", ""), None)
        return {"resolved": resolved["state"] == "resolved", "vendor": site["vendor"]}

    def _ingest_download(self, s: dict, name: str, rel: str, source_url: str | None) -> dict:
        sid = s["session_id"]
        work = (self.work_dir / sid).resolve()
        path = (work / rel).resolve() if not os.path.isabs(rel) else Path(rel).resolve()
        rec = {"name": name, "state": "rejected"}
        if not is_within(path, work) or not path.is_file():
            rec["reason"] = "download outside the session work directory or missing"
        elif path.name.endswith(PARTIAL_SUFFIXES):
            rec["state"], rec["reason"] = "interrupted", "partial download"
        elif path.stat().st_size > int(self.cfg["max_download_bytes"]):
            rec["reason"] = "download exceeds size limit"
        else:
            sha, _, size = hash_file(path)
            res = self.archive.ingest(path, submitter=f"browser:{s['profile']}", mission_hint=s["mission_id"])
            rec.update(state="verified", sha256=sha, size=size, archive_status=res.get("status"))
            self.publish("archive", "file-received", f"Browser download {safe_name(name)} -> archive ({res.get('status')})",
                         mission_id=s["mission_id"])
        with self.store.tx() as db:
            db.execute("INSERT INTO browser_downloads (session_id, mission_id, name, source_url, local_path, sha256, size, state,"
                       " archive_status, at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (sid, s["mission_id"], safe_name(name), (source_url or "")[:500], str(path), rec.get("sha256"),
                        rec.get("size"), rec["state"], rec.get("archive_status"), utc_now()))
        return rec

    def _step(self, key: str, state: str, detail: str = "") -> None:
        with self.store.tx() as db:
            db.execute("UPDATE browser_steps SET state=?, detail=?, updated_at=? WHERE step_key=?", (state, detail[:300], utc_now(), key))

    def resolve_step(self, step_key: str, outcome: str, actor: str) -> dict:
        """Owner decides the outcome of a submit whose result is unknown (never auto-repeated)."""
        if actor != "operator" or outcome not in ("succeeded", "failed"):
            raise BrowserPolicyError("only the operator can resolve a step as succeeded/failed")
        row = self.store.one("SELECT * FROM browser_steps WHERE step_key=?", (step_key,))
        if not row or row["state"] not in ("unknown", "started"):
            raise BrowserPolicyError("step is not awaiting a decision")
        if outcome == "failed":
            with self.store.tx() as db:  # a failed step may be attempted again with the same key
                db.execute("DELETE FROM browser_steps WHERE step_key=?", (step_key,))
                audit_append(db, actor, "browser.step.resolve", step_key, {"outcome": outcome})
            return {"step_key": step_key, "state": "cleared-for-retry"}
        self._step(step_key, "succeeded", f"resolved by {actor}")
        with self.store.tx() as db:
            audit_append(db, actor, "browser.step.resolve", step_key, {"outcome": outcome})
        return self.store.one("SELECT * FROM browser_steps WHERE step_key=?", (step_key,))

    def _record(self, sid, actor, action, args, decision, reason, url=None, text="", evidence=None) -> None:
        target = str(args.get("url") or args.get("target") or args.get("key") or args.get("action") or "")[:300]
        with self.store.tx() as db:
            db.execute("INSERT INTO browser_actions (session_id, actor, action, target, decision, reason, page_url, result_sha256,"
                       " evidence_path, at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (sid, actor, action, target, decision, reason[:300], url, sha256_bytes((text or "").encode()) if text else None,
                        evidence, utc_now()))
            if decision in ("deny", "halt") or action in ("upload", "navigate") or action in SUBMIT_CLASS:
                audit_append(db, actor, f"browser.{action}.{decision}", sid, {"target": target, "reason": reason[:200]})

    # -- status detection / recheck / viewing ------------------------------------------------------
    def recheck(self, sid: str, actor: str = "system") -> dict:
        """Read-only snapshot: detect challenges and status markers; resolves an open challenge if it is gone."""
        s = self.session(sid)
        client = self.clients.get(sid)
        if not client or not client.alive():
            raise BrowserPolicyError("session not running")
        res = client.call_tool("browser_snapshot", {})
        text = res.get("text", "")
        url = (PAGE_URL_RE.search(text) or [None, None])[1] or s["last_url"]
        det = detect(text, url or "", (PAGE_TITLE_RE.search(text) or [None, ""])[1])
        prof = self.profile(s["profile"])
        out = {"session_id": sid, "challenge": det, "observed_status": self._markers(prof, text), "page_url": url}
        c = self.challenges.open_for_session(sid)
        if c:
            r = self.challenges.resolve(c["id"], actor if actor != "system" else "system", det)
            out["challenge_state"] = r["state"]
            if r["state"] == "resolved":
                self._set_session(sid, state="active")
        elif det["kind"] != "none" and s["state"] == "active":
            self._set_session(sid, state="challenge")
            out["challenge_id"] = self.challenges.open(sid, s["mission_id"], det, url or "")["id"]
        self._record(sid, actor, "recheck", {}, "allow", "", url, text, None)
        return out

    def screenshot(self, sid: str, actor: str) -> dict:
        """Read-only view for the owner (desktop or paired device with browser.view scope)."""
        client = self.clients.get(sid)
        if not client or not client.alive():
            raise BrowserPolicyError("session not running")
        res = client.call_tool("browser_take_screenshot", {"type": "png"})
        self._record(sid, actor, "screenshot", {}, "allow", "read-only view", None, res.get("text", ""), None)
        img = (res.get("images") or [{}])[0]
        return {"session_id": sid, "mime": img.get("mimeType", "image/png"), "data": img.get("data", "")}

    # -- crash detection + recovery (module Q uses these) ----------------------------------------------
    def health_check(self) -> list[str]:
        dead = []
        for r in self.store.query("SELECT session_id FROM browser_sessions WHERE state IN ('active','challenge','manual-auth')"):
            c = self.clients.get(r["session_id"])
            if not c or not c.alive():
                self._set_session(r["session_id"], state="crashed", pid=None)
                with self.store.tx() as db:
                    db.execute("UPDATE browser_steps SET state='unknown', updated_at=? WHERE session_id=? AND state='started'",
                               (utc_now(), r["session_id"]))
                dead.append(r["session_id"])
        return dead

    def recover_session(self, sid: str) -> dict:
        s = self.session(sid)
        if self.estop_active():
            return {"session_id": sid, "recovered": False, "reason": "emergency stop active"}
        if s["state"] != "crashed":
            return {"session_id": sid, "recovered": False, "reason": f"state {s['state']}"}
        if s["restarts"] >= int(self.cfg["max_restarts_per_hour"]):
            self.publish("recovery", "human-required", f"browser session {sid} keeps crashing; manual check needed",
                         mission_id=s["mission_id"])
            return {"session_id": sid, "recovered": False, "reason": "restart limit reached"}
        prof = self.profile(s["profile"])
        client = self.transport_factory(s["profile"], self.work_dir / sid, bool(prof.get("headless", self.cfg.get("headless", True))))
        client.start()
        self.clients[sid] = client
        self.locks.setdefault(sid, threading.Lock())
        self._set_session(sid, state="active", restarts=s["restarts"] + 1,
                          pid=getattr(getattr(client, "proc", None), "pid", None))
        nav = None
        if s["last_url"]:
            ok, _ = url_decision(s["last_url"], prof.get("allowed_domains", []), self.cfg["denied_domains"],
                                 self.cfg["automation_permitted_services"])
            if ok:  # navigation (GET) is the only thing replayed; submits never are
                nav = self.act(sid, "system", "navigate", {"url": s["last_url"]}) if "navigate" in prof.get("allowed_actions", []) else None
        return {"session_id": sid, "recovered": True, "renavigated": bool(nav)}

    def interrupted_downloads(self) -> list[dict]:
        out = []
        if not self.work_dir.is_dir():
            return out
        for p in self.work_dir.glob("bs-*/*"):
            if p.is_file() and p.name.endswith(PARTIAL_SUFFIXES):
                out.append({"session_id": p.parent.name, "file": p.name, "size": p.stat().st_size})
        return out

    def stop_all(self) -> None:
        for sid, c in list(self.clients.items()):
            try:
                c.close()
            except Exception:
                pass
            self.clients.pop(sid, None)
            self._set_session(sid, state="closed", pid=None)

    def view(self) -> dict:
        return {"enabled": self.enabled, "estop": self.estop_active(), "sessions": self.sessions(),
                "profiles": {k: {"agent": v["agent"], "allowed_domains": v.get("allowed_domains", []),
                                 "allowed_actions": v.get("allowed_actions", [])} for k, v in self.cfg.get("profiles", {}).items()},
                "denied_domains": self.cfg["denied_domains"],
                "recent_actions": self.store.query("SELECT * FROM browser_actions ORDER BY id DESC LIMIT 50"),
                "downloads": self.store.query("SELECT * FROM browser_downloads ORDER BY id DESC LIMIT 50"),
                "steps_unknown": self.store.query("SELECT * FROM browser_steps WHERE state IN ('unknown','started')")}
