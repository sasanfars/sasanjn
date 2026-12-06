"""Secretary facade: wires modules A-J (RC1) and K-R (RC2), event fan-out, recovery and health."""

from __future__ import annotations

import contextlib
import json
import shutil
import threading
import time
from pathlib import Path

from . import MISSION_ID, SCOPE, __version__
from .apipool import ApiPool
from .approvals import Approvals, Notifications
from .browserctl import SUBMIT_CLASS, BrowserController, BrowserPolicyError
from .challenge import ChallengeHandler
from .defects import DefectRegister
from .gateway import Gateway
from .mcp_stdio import MCPError
from .ops import HumanRequired, Ops, PermanentError, TransientError, UnknownOutcome
from .recovery import Recovery
from .remote import SENSITIVE, Remote, RemoteError
from .archive import Archive, ManualUploader, MockDriveUploader, Transfers
from .browser import BrowserBridge
from .channels import OpenCodeP1, bridge_inventory
from .config import resolve
from .intel import RouterView, get_provider
from .memory import AgentMemory
from .missions import Missions
from .pet import Pet, load_theme
from .qa import QA
from .registry import Registry
from .router import plan as route_plan
from .security import Permissions, audit_append, audit_verify
from .store import Store
from .util import utc_now


PET_EVENT = {"estop": "critical-defect", "security": "critical-defect", "recovery": "error", "test-completed": "mission-completed",
             "file-delivered": "archive-verified", "approval-needed": "human-required"}
PRIORITY_SEVERITY = {"critical": "critical", "high": "high", "normal": "info", "low": "info"}
SEVERITY = {"critical-defect": "critical", "captcha": "high", "human-required": "warning", "error": "warning",
            "mission-completed": "info", "archive-verified": "info", "file-received": "info", "agent-working": "info"}


class Secretary:
    def __init__(self, cfg: dict, transport_factory=None):
        self.cfg = cfg
        self.r = lambda v: resolve(cfg, v)
        self.state_dir = Path(cfg["_state"])
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.state_dir / "secretary.sqlite3")
        self.lock = threading.RLock()
        perms = json.loads(self.r(cfg["security"]["permissions"]).read_text(encoding="utf-8"))
        self.permissions = Permissions(perms["profiles"])
        self.notifications = Notifications(self.store)
        theme = load_theme(self.r(cfg["pet"]["theme"]))
        self.pet = Pet(self.store, theme, float(cfg["pet"]["decay_seconds"]), bool(cfg["notifications"]["sound"]))
        self.approvals = Approvals(self.store, self.permissions, cfg["security"]["require_approval"])
        comps = {k: (str(self.r(v)) if v else "") for k, v in cfg["components"].items()}
        self.components = comps
        self.memory = AgentMemory(self.store, comps.get("agent_memory_dir") or None,
                                  notify=lambda kind, text, mid=None: self.emit(kind, text, mid))
        self.registry = Registry(self.store, self.permissions)
        self.missions = Missions(self.store, self.permissions, self.memory, self.emit,
                                 float(cfg["missions"]["unobservable_after_seconds"]))
        self.archive = Archive(self.store, cfg, self.r, classifier=self.memory.classifier(), events=self.emit)
        t = cfg["transfers"]
        uploader = (MockDriveUploader(self.r(t["mock_remote_dir"])) if t["uploader"] == "mock"
                    else ManualUploader(self.r(t["manual_manifest_dir"])))
        self.transfers = Transfers(self.store, cfg, uploader, self.approvals, self.emit, permissions=self.permissions)
        self.browser = BrowserBridge(self.store, cfg, self.state_dir, self.archive.inbox, self.emit, self.missions)
        self.qa = QA(self.store, self.permissions, self.approvals, comps.get("qa_adapter_dir") or None, cfg, self.emit,
                     self.memory)
        self.opencode = OpenCodeP1(self.store, self.approvals, comps.get("opencode_p1_dir") or None, cfg["opencode_p1"])
        self.router_view = RouterView(comps.get("model_router_dir") or None)
        self.intel = get_provider(cfg["intelligence"]["provider"])
        # ---- RC2 modules K-R ------------------------------------------------------------
        self.gateway = Gateway(self.store, cfg, desktop_sink=self._desktop_sink)
        self.apipool = ApiPool(self.store, cfg, self.r)
        self.ops = Ops(self.store, cfg, self.permissions, self.approvals, self.registry, self.apipool,
                       publish=self.publish, state_dir=self.state_dir)
        self.remote = Remote(self.store, cfg, self.state_dir, self.permissions)
        self.challenges = ChallengeHandler(self.store, cfg, self.missions, self.publish, self.permissions)
        self.browserctl = BrowserController(self.store, cfg, self.permissions, self.approvals, self.archive, self.challenges,
                                            self.publish, paused=self.ops.is_paused,
                                            transport_factory=transport_factory)
        self.ops.estop_check = self.browserctl.estop_active
        self.approvals.on_request = lambda action, aid: self.publish("security", "approval-needed",
                                                                     f"Approval needed: {action} (#{aid})")
        self.defects = DefectRegister(self.store, self.permissions)
        self.recovery = Recovery(self)
        self._register_jobs()
        # RC2.3 (performance C): readiness. "recovering" = the Agent-Memory outbox backlog is still being replayed
        # in the background; operations whose result depends on it answer 503 until "ready".
        self._stop = threading.Event()
        self._replay_thread = None
        mcfg = cfg.get("memory", {})
        budget = mcfg.get("startup_replay_budget_seconds", 2.0)
        self._replay_budget = None if budget is None else max(0.0, float(budget))
        self._group_commit = min(500, max(1, int(mcfg.get("group_commit_rows", 32))))  # bounded crash window
        self.readiness = {"state": "starting", "memory_replay": {"state": "not-started"}}
        self.recovery_report = self._startup()

    # -- events: every module publishes through the Notification Gateway (module P) ---------------
    def emit(self, kind: str, text: str, mission_id: str | None = None):
        """RC1 event API (modules A-J); now routed through the gateway."""
        self.publish("secretary", kind, text, mission_id=mission_id)

    def publish(self, source: str, kind: str, title: str, body: str = "", mission_id: str | None = None,
                priority: str | None = None, dedupe_key: str | None = None):
        try:
            return self.gateway.publish(source, kind, title, body, mission_id, priority, dedupe_key)
        except Exception as exc:  # notification failure must never break the operation that emitted it
            print(f"[gateway] {exc.__class__.__name__}: {exc}", flush=True)
            return None

    def _desktop_sink(self, n: dict) -> None:
        """AQ-PET Desktop transport: RC1 notification list + PET state."""
        kind = n["kind"]
        self.pet.on_event(PET_EVENT.get(kind, kind), n["title"])
        if kind != "approval-needed":  # approvals already write their own desktop notification (RC1)
            self.notifications.add(kind, SEVERITY.get(kind) or PRIORITY_SEVERITY[n["priority"]], n["title"][:200],
                                   n.get("body", ""), n.get("mission_id"))

    # -- RC2 job kinds for the continuous operations engine ---------------------------------------
    def _register_jobs(self):
        ops = self.ops
        ops.register("archive.scan", lambda ctx: {"items": len(self.archive.scan_inbox())})
        ops.register("transfers.process", lambda ctx: {"attempts": self.transfers.process()}, network=True)
        ops.register("missions.sweep", lambda ctx: {"moved": self.missions.sweep_unobservable()})
        ops.register("gateway.process", lambda ctx: self.gateway.process())
        ops.register("recovery.check", lambda ctx: {"events": len(self.recovery.run("tick"))})

        def browser_recheck(ctx):
            try:
                return self.browserctl.recheck(ctx.payload["session_id"])
            except BrowserPolicyError as exc:
                raise PermanentError(str(exc)) from None
            except MCPError as exc:
                raise TransientError(str(exc)) from None
        ops.register("browser.recheck", browser_recheck)

        def browser_step(ctx):
            p = ctx.payload
            submit = p["action"] in SUBMIT_CLASS
            try:
                res = self.browserctl.act(p["session_id"], p.get("as_agent") or ctx.job["created_by"], p["action"],
                                          p.get("args", {}), p.get("step_key"))
            except BrowserPolicyError as exc:
                if "session is challenge" in str(exc) or "mission is paused" in str(exc):
                    raise HumanRequired(str(exc)) from None
                raise PermanentError(str(exc)) from None
            except MCPError as exc:
                raise (UnknownOutcome if submit else TransientError)(str(exc)) from None
            if res.get("challenge", {}).get("kind", "none") != "none" and not res.get("auto_test_challenge", {}).get("resolved"):
                raise HumanRequired(f"security challenge: {res['challenge']['kind']}")
            if res.get("halted"):
                raise PermanentError("halted: " + res.get("reason", ""))
            return {k: v for k, v in res.items() if k != "images"}
        ops.register("browser.step", browser_step)

        def provider_mock(ctx):
            p = ctx.payload
            return self.apipool.invoke(ctx.job["provider"], p["model"], p.get("prompt", ""), float(ctx.job["cost_units"]),
                                       job_id=ctx.job["id"], classification=p.get("classification", "L1"))
        ops.register("provider.invoke", provider_mock, needs_approval="provider.invoke")

        def agent_probe_mock(ctx):  # simulation hook: real probes need authorized channels (P-01)
            ok = bool(ctx.payload.get("available", True))
            self.ops.set_agent_available(ctx.payload["agent_id"], ok, ctx.payload.get("reason", "mock probe"))
            return {"agent_id": ctx.payload["agent_id"], "available": ok, "mode": "mock"}
        ops.register("agent.probe.mock", agent_probe_mock)

    # -- startup / recovery / shutdown ------------------------------------------------
    def _startup(self) -> dict:
        report = {"at": utc_now(), "version": __version__}
        clean = self.store.meta_get("clean_shutdown", "1")
        report["previous_shutdown"] = "clean" if clean == "1" else "unclean"
        report["db_integrity"] = self.store.integrity()
        if report["db_integrity"] != "ok":
            raise RuntimeError("state database integrity check failed; restore from backup (see ROLLBACK.md)")
        report["audit"] = audit_verify(self.store.query("SELECT * FROM audit ORDER BY seq"))
        if not report["audit"]["ok"]:
            self.emit("critical-defect", "audit chain verification failed")
            with self.store.tx() as db:
                db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                           ("audit-chain-broken", "critical", json.dumps(report["audit"]), utc_now()))
        if clean != "1":
            report["transfers_reset"] = self.transfers.recover()
        seed_path = self.r(self.cfg["agents_seed"])
        if seed_path.is_file():
            report["agents_seeded"] = self.registry.seed(json.loads(seed_path.read_text(encoding="utf-8"))["agents"])
        else:
            self.registry.refresh_permissions()
        dseed = self.r(self.cfg["defects_seed"])
        if dseed.is_file():
            report["defects_seeded"] = self.qa.seed_defects(json.loads(dseed.read_text(encoding="utf-8"))["defects"])
        report["memory_outbox_stranded"] = self.memory.recover_stranded()  # RC2.2 OC-RC2-001 upgrade recovery
        t0 = time.monotonic()
        deadline = None if self._replay_budget is None else t0 + self._replay_budget
        report["memory_outbox"] = self.memory.replay_outbox(force=True, deadline=deadline, stop=self._replay_stop,
                                                            group_commit=self._group_commit)
        report["memory_outbox"]["startup_seconds"] = round(time.monotonic() - t0, 3)
        report["unobservable"] = self.missions.sweep_unobservable()
        report["rc2_recovery"] = self.recovery.run("restart", unclean=(clean != "1"))
        report["schema"] = {"version": self.store.meta_get("schema_version"), "migrated_from": self.store.meta_get("migrated_from")}
        self.store.meta_set("clean_shutdown", "0")
        with self.store.tx() as db:
            audit_append(db, "system", "secretary.start", __version__, {"previous": report["previous_shutdown"]})
        backlog = report["memory_outbox"].get("deferred_budget", 0) + report["memory_outbox"].get("stopped", 0)
        if backlog:
            self._start_background_replay(backlog)
        elif report["memory_outbox"].get("available") is False:
            self.readiness = {"state": "ready", "memory_replay": {"state": "agent-memory-unavailable",
                                                                  "pending": self.memory.pending_count()}}
        else:
            self.readiness = {"state": "ready", "memory_replay": {"state": "complete-at-startup",
                                                                  "seconds": report["memory_outbox"]["startup_seconds"]}}
        return report

    # -- RC2.3: bounded start-up recovery, background continuation ---------------------------------
    def _replay_stop(self) -> bool:
        """Replay pauses on shutdown and while the emergency stop is active (rows stay pending)."""
        if self._stop.is_set():
            return True
        try:
            return bool(self.browserctl.estop_active()) if hasattr(self, "browserctl") else False
        except Exception:
            return True  # cannot evaluate the emergency stop: do not continue recovery work

    def _start_background_replay(self, backlog: int) -> None:
        started = time.monotonic()
        self.readiness = {"state": "recovering", "memory_replay": {"state": "running", "backlog_at_start": backlog,
                                                                   "replayed": 0}}

        def run():
            info = self.readiness["memory_replay"]
            try:
                while not self._replay_stop():
                    res = self.memory.replay_outbox(force=True, stop=self._replay_stop, group_commit=self._group_commit)
                    if res.get("busy"):
                        self._stop.wait(0.05)
                        continue
                    info["replayed"] += res.get("replayed", 0) + res.get("conflicts", 0) + res.get("failed", 0)
                    if res.get("retry") or res.get("error") or not res.get("available", True):
                        info.update(state="deferred-to-tick", last=res)  # component unavailable: backoff via tick
                        break
                    if not res.get("stopped") and not res.get("deferred"):
                        info["state"] = "complete"
                        break
                else:
                    info["state"] = "paused"  # shutdown or emergency stop; rows remain pending (idempotent)
            except Exception as exc:  # never crash the process; rows remain pending
                info.update(state="error", error=exc.__class__.__name__)
            finally:
                info["seconds"] = round(time.monotonic() - started, 3)
                if info["state"] in ("complete", "deferred-to-tick"):
                    self.readiness["state"] = "ready"
                with contextlib.suppress(Exception):
                    with self.store.tx() as db:
                        db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at)"
                                   " VALUES (?,?,?,?,?,?)", ("restart", "memory-outbox-background-replay",
                                                             json.dumps({"backlog": backlog, "replayed": info["replayed"]}),
                                                             "replay", info["state"], utc_now()))

        self._replay_thread = threading.Thread(target=run, name="aqsec-memory-replay", daemon=True)
        self._replay_thread.start()

    def wait_ready(self, timeout: float | None = None) -> bool:
        t = self._replay_thread
        if t is not None:
            t.join(timeout)
        return self.readiness["state"] == "ready"

    def shutdown(self):
        self._stop.set()  # RC2.3: stop background recovery between two rows, then wait for it
        if self._replay_thread is not None:
            self._replay_thread.join(30)
        try:
            self.ops.stop(grace=5)
            self.browserctl.stop_all()
        except Exception as exc:
            print(f"[shutdown] {exc.__class__.__name__}", flush=True)
        with self.store.tx() as db:
            audit_append(db, "system", "secretary.stop", __version__, {})
        self.store.meta_set("clean_shutdown", "1")
        self.store.close()  # RC2.3: the reused connection is released (reopened if the object is used again)

    # -- periodic work -----------------------------------------------------------------
    def tick(self) -> dict:
        with self.lock:
            out = {"inbox": self.archive.scan_inbox(), "transfers": self.transfers.process(),
                   "unobservable": self.missions.sweep_unobservable(), "gateway": self.gateway.process()}
            now = __import__("time").time()
            if now - getattr(self, "_last_recovery", 0) > 60:
                self._last_recovery = now
                out["recovery"] = len(self.recovery.run("tick"))
        # RC2.2 (OC-RC2-001): durable memory writes are retried while running, with the persisted backoff.
        # RC2.3 (performance D): OUTSIDE the global API lock. An Agent-Memory call can wait ~10 s on a locked
        # database; RC2.2 held every API request behind it. The replay has its own single-flight lock, the
        # mission mirror its own ordering lock, and every Secretary write is a short Store transaction.
        try:
            if self.memory.due() and not self._replay_stop():
                out["memory_outbox"] = self.memory.replay_outbox(force=False, limit=200, stop=self._replay_stop,
                                                                 group_commit=self._group_commit)
        except Exception as exc:  # never let a replay problem stop the tick
            out["memory_outbox"] = {"error": exc.__class__.__name__}
        if self.readiness.get("state") != "ready" and not (self._replay_thread and self._replay_thread.is_alive()):
            with contextlib.suppress(Exception):  # e.g. the backlog was paused by an emergency stop, then drained
                if self.memory.pending_count() == 0:
                    self.readiness["state"] = "ready"
                    self.readiness["memory_replay"]["state"] = "complete-via-tick"
        return out

    # -- read models for UI/API -------------------------------------------------------------
    def health(self) -> dict:
        disk = shutil.disk_usage(self.state_dir)
        return {
            "version": __version__, "mission": MISSION_ID, "scope": SCOPE,
            "core_lock": "AQ-CORE-LOCK-001 ACTIVE", "live": "NO-GO", "pilot": "NO-GO",
            "db_integrity": self.store.integrity(),
            "audit": audit_verify(self.store.query("SELECT * FROM audit ORDER BY seq")),
            "disk_free_mb": disk.free // (1024 * 1024),
            "agent_memory": self.memory.status(),
            "model_router": {"available": self.router_view.status().get("available")},
            "qa_adapter": self.qa.adapter_status(),
            "opencode_p1": {"available": self.opencode.available()},
            "browser": {"enabled": self.browser.enabled},
            "intelligence": self.intel.name,
            "recovery": self.recovery_report,
            "readiness": self.readiness,
            "windows_execution": "PENDING (not yet run by an authorized Windows executor)",
            "rc2": {"browser_controller": {"enabled": self.browserctl.enabled, "estop": self.browserctl.estop_active(),
                                           "mcp_command": self.cfg["browser_controller"]["mcp_command"]},
                    "ops": self.ops.resources(), "remote": {"enabled": self.remote.enabled},
                    "gateway": self.gateway.stats(), "api_pool": {"providers": len(self.apipool.providers),
                                                                   "invocation": "mock-only"},
                    "defects": self.defects.summary(),
                    "mobile_device_acceptance": "PENDING (no physical device test executed)"},
        }

    def state(self) -> dict:
        return {
            "pet": self.pet.current(),
            "counts": {
                "agents": self.store.one("SELECT COUNT(*) n FROM agents")["n"],
                "missions": self.store.one("SELECT COUNT(*) n FROM missions")["n"],
                "pending_approvals": self.store.one("SELECT COUNT(*) n FROM approvals WHERE state='pending'")["n"],
                "unacked_notifications": self.store.one("SELECT COUNT(*) n FROM notifications WHERE acknowledged=0")["n"],
                "archive_items": self.store.one("SELECT COUNT(*) n FROM archive_items")["n"],
                "quarantined": self.store.one("SELECT COUNT(*) n FROM archive_items WHERE status='quarantined'")["n"],
                "transfers_open": self.store.one("SELECT COUNT(*) n FROM transfers WHERE state NOT IN ('verified','denied','failed')")["n"],
                "open_blockers": self.store.one("SELECT COUNT(*) n FROM defects WHERE release_blocker=1 AND status NOT IN ('verified','wontfix')")["n"],
                "security_events": self.store.one("SELECT COUNT(*) n FROM security_events")["n"],
                "jobs_queued": self.store.one("SELECT COUNT(*) n FROM ops_jobs WHERE status='queued'")["n"],
                "jobs_unknown": self.store.one("SELECT COUNT(*) n FROM ops_jobs WHERE status='unknown'")["n"],
                "open_challenges": self.store.one("SELECT COUNT(*) n FROM challenges WHERE state='open'")["n"],
                "devices": self.store.one("SELECT COUNT(*) n FROM remote_devices WHERE revoked=0")["n"],
                "browser_sessions": self.store.one("SELECT COUNT(*) n FROM browser_sessions WHERE state NOT IN ('closed','stopped')")["n"],
            },
            "estop": self.browserctl.estop_active(),
            "pending_human": self.approvals.pending() + [
                {"kind": "mission", **m} for m in self.store.query(
                    "SELECT mission_id, title, state FROM missions WHERE state='waiting-human'")],
            "notifications": self.notifications.list(limit=30),
        }

    def plan_route(self, agent_id: str, payload: dict) -> dict:
        try:
            agent = self.registry.get(agent_id)
        except Exception:
            agent = None
        return route_plan(agent, payload, self.cfg)

    def security_view(self) -> dict:
        return {"events": self.store.query("SELECT * FROM security_events ORDER BY id DESC LIMIT 100"),
                "audit_tail": self.store.query("SELECT seq, at, actor, action, target FROM audit ORDER BY seq DESC LIMIT 50"),
                "audit_verify": audit_verify(self.store.query("SELECT * FROM audit ORDER BY seq")),
                "require_approval": sorted(self.approvals.require),
                "profiles": {k: sorted(v) for k, v in self.permissions.profiles.items()}}

    def inventory(self) -> list[dict]:
        return bridge_inventory(self.components)

    # -- remote control dispatcher (module N); auth + scope + confirmation already enforced ----------
    def remote_execute(self, device: dict, action: str, params: dict, confirmed: bool = False) -> dict:
        actor = "remote:" + device["device_id"]
        self.remote.check_scope(device, action)
        if action == "approval.decide":
            appr = self.approvals.get(int(params["id"]))
            if not appr:
                raise RemoteError("unknown approval", 404)
            if appr["action"] in self.cfg["remote"]["remote_denied_actions"]:
                raise RemoteError(f"approvals for {appr['action']} must be decided on the desktop")
        if action in SENSITIVE and not confirmed:
            return self.remote.request_confirmation(device, action, params, self._remote_summary(action, params))
        if action == "status":
            st = self.state()
            from urllib.parse import urlparse
            counts = dict(st["counts"])
            counts["waiting_human"] = self.store.one("SELECT COUNT(*) n FROM missions WHERE state='waiting-human'")["n"]
            chs = [{"id": c["id"], "kind": c["kind"], "mission_id": c["mission_id"], "session_id": c["session_id"],
                    "host": urlparse(c["url"] or "").netloc} for c in self.challenges.list("open")[:20]]
            return {"pet": st["pet"], "counts": counts, "estop": st["estop"], "challenges": chs,
                    "pending_human": st["pending_human"][:20]}
        if action == "missions":
            return [{k: m[k] for k in ("mission_id", "title", "state", "assignee", "updated_at")} |
                    {"paused": self.ops.is_paused(m["mission_id"]), "lanes": self.challenges.lanes(m["mission_id"])}
                    for m in self.missions.list()[:100]]
        if action == "agents":
            return [{k: a.get(k) for k in ("agent_id", "name", "status")} for a in self.registry.list()]
        if action == "approvals":
            return [{k: a[k] for k in ("id", "action", "requested_by", "state", "created_at")}
                    | {"remote_decidable": a["action"] not in self.cfg["remote"]["remote_denied_actions"]}
                    for a in self.approvals.pending()]
        if action == "notifications":
            return self.gateway.pull_for_device(device["device_id"], device["settings"], int(params.get("limit", 50)))
        if action == "notification.receipt":
            return self.gateway.receipt(device["device_id"], int(params["delivery_id"]), params.get("status", "delivered"))
        if action == "settings.update":
            return self.remote.update_settings(device, params)
        if action == "mission.pause":
            return self.ops.pause_mission(params["mission_id"], actor, params.get("reason", "remote pause"), authorized=True)
        if action == "mission.resume":
            return self.ops.resume_mission(params["mission_id"], actor, authorized=True)
        if action == "approval.decide":
            res = self.approvals.decide(int(params["id"]), bool(params["approve"]), "operator", f"remote:{device['device_id']} "
                                        + str(params.get("reason", ""))[:200])
            with self.store.tx() as db:
                from .security import audit_append
                audit_append(db, actor, "remote.approval.decide", str(params["id"]), {"approve": bool(params["approve"])})
            return res
        if action == "estop":
            res = self.browserctl.estop(actor, params.get("reason", "remote emergency stop"))
            return res
        if action == "challenge.recheck":
            return self.browserctl.recheck(params["session_id"], "system")
        if action == "browser.screenshot":
            return self.browserctl.screenshot(params["session_id"], actor)
        raise RemoteError("unknown remote action", 400)

    def _remote_summary(self, action: str, params: dict) -> str:
        if action == "approval.decide":
            a = self.approvals.get(int(params["id"]))
            return f"{'APPROVE' if params.get('approve') else 'DENY'} approval #{params['id']} ({a['action']})"
        if action == "mission.resume":
            return f"Resume mission {params.get('mission_id')}"
        return action
