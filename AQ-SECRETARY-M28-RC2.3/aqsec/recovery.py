"""Module Q: Autonomous Recovery.

One coordinator runs at start-up (trigger 'restart') and periodically ('tick'):

  browser closure      dead MCP/browser process -> session 'crashed' -> restart with the same
                       persistent profile, re-navigate to the last allowed URL (GET only),
                       open submit steps -> 'unknown' (never replayed). Restart limit per session.
  application crash /  unclean previous shutdown -> interrupted ops jobs (reversible: requeue,
  system restart       irreversible: 'unknown' + owner decision), transfer queue reset (RC1).
  network loss         ops engine backs off network jobs; a degraded flag is raised/cleared.
  interrupted download partial files in browser work dirs are recorded, never ingested.
  failed uploads       transfers in 'uploading' with unknown outcome: READBACK FIRST (does the
                       remote already hold the exact bytes?) before any re-upload.
  expired sessions     detected by the challenge handler -> manual authentication request.
  agent unavailability jobs wait (not fail); when the agent is marked available again they run.
  incomplete tests     QA assignments without an independent result past the deadline and QA
                       runs that are not sealed/complete are flagged 'incomplete' (never accepted).

Rule: irreversible operations whose previous outcome is unknown are NEVER repeated automatically.
"""

from __future__ import annotations

import json
import time

from .util import utc_now


class Recovery:
    def __init__(self, sec, clock=time.time):
        self.sec = sec
        self.store = sec.store
        self.clock = clock

    def _event(self, trigger: str, kind: str, target: str, action: str, outcome: str) -> dict:
        with self.store.tx() as db:
            db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                       (trigger, kind, str(target)[:200], action, outcome, utc_now()))
        return {"kind": kind, "target": target, "action": action, "outcome": outcome}

    def run(self, trigger: str = "tick", unclean: bool = False) -> list[dict]:
        out: list[dict] = []
        sec = self.sec
        if unclean or trigger == "restart":
            rec = sec.ops.recover_interrupted()
            for jid in rec["requeued"]:
                out.append({"kind": "ops-job", "target": jid, "action": "requeue", "outcome": "ok"})
            for jid in rec["unknown"]:
                out.append({"kind": "ops-job", "target": jid, "action": "hold-unknown", "outcome": "human-required"})
            # browser sessions cannot survive a process restart: mark and (optionally) recover
            with self.store.tx() as db:
                db.execute("UPDATE browser_sessions SET state='crashed', pid=NULL WHERE state IN ('active','challenge')")
                db.execute("UPDATE browser_steps SET state='unknown', updated_at=? WHERE state='started'", (utc_now(),))
        # browser closure
        if sec.browserctl.enabled:
            for sid in sec.browserctl.health_check():
                out.append(self._event(trigger, "browser-closed", sid, "detected", "crashed"))
            for r in self.store.query("SELECT session_id FROM browser_sessions WHERE state='crashed'"):
                try:
                    res = sec.browserctl.recover_session(r["session_id"])
                    out.append(self._event(trigger, "browser-session", r["session_id"], "restart",
                                           "recovered" if res.get("recovered") else res.get("reason", "not-recovered")))
                    if not res.get("recovered") and res.get("reason") != "emergency stop active":
                        with self.store.tx() as db:
                            db.execute("UPDATE browser_sessions SET state='closed' WHERE session_id=? AND state='crashed'",
                                       (r["session_id"],))
                except Exception as exc:
                    out.append(self._event(trigger, "browser-session", r["session_id"], "restart", f"error:{exc.__class__.__name__}"))
            # interrupted downloads
            for d in sec.browserctl.interrupted_downloads():
                key = f"{d['session_id']}/{d['file']}"
                if not self.store.one("SELECT 1 x FROM recovery_events WHERE kind='download-interrupted' AND target=?", (key,)):
                    out.append(self._event(trigger, "download-interrupted", key, "recorded-not-ingested", "human-may-retry"))
                    sec.gateway.publish("recovery", "recovery", f"Interrupted download {d['file']} (not ingested)",
                                        dedupe_key=f"dl-int|{key}")
        # failed / unknown uploads: readback first
        for t in self.store.query("SELECT * FROM transfers WHERE state='unknown'"):
            out.append(self._upload_readback_first(trigger, t))
        # incomplete tests
        out += self._incomplete_tests(trigger)
        # network state
        if sec.ops.network["degraded"]:
            out.append(self._event(trigger, "network", "ops", "backoff", "degraded"))
        return out

    def _upload_readback_first(self, trigger: str, t: dict) -> dict:
        tr = self.sec.transfers
        finder = getattr(tr.uploader, "find_by_sha256", None)
        if finder is None:
            if self.store.one("SELECT 1 x FROM recovery_events WHERE kind='upload-unknown' AND target=?", (str(t["id"]),)):
                return {"kind": "upload-unknown", "target": t["id"], "action": "awaiting-manual-readback", "outcome": "pending"}
            self.sec.gateway.publish("recovery", "human-required",
                                     f"Transfer {t['id']}: upload outcome unknown and the route cannot read back - check manually",
                                     dedupe_key=f"upl-unknown|{t['id']}")
            return self._event(trigger, "upload-unknown", t["id"], "manual-readback-required", "human-required")
        found = finder(t["item_sha256"], t["destination"])
        if found:
            rb = tr.uploader.readback(found["remote_id"], found["name"], t["destination"])
            item = self.store.one("SELECT md5, size FROM archive_items WHERE sha256=?", (t["item_sha256"],))
            # RC2.2: compare SHA-256 too when the route reports it (md5+size alone is weaker)
            if (rb.get("md5") == item["md5"] and int(rb.get("size", -1)) == int(item["size"])
                    and rb.get("sha256", t["item_sha256"]) == t["item_sha256"]):
                with self.store.tx() as db:
                    db.execute("UPDATE transfers SET state='verified', remote_id=?, remote_md5=?, remote_size=? WHERE id=?",
                               (found["remote_id"], rb["md5"], rb["size"], t["id"]))
                return self._event(trigger, "upload-unknown", t["id"], "readback-found-existing", "verified-no-reupload")
        with self.store.tx() as db:
            db.execute("UPDATE transfers SET state='retry', next_attempt_at=0 WHERE id=?", (t["id"],))
        return self._event(trigger, "upload-unknown", t["id"], "readback-absent", "requeued-for-upload")

    def _incomplete_tests(self, trigger: str) -> list[dict]:
        out = []
        for r in self.store.query("SELECT run_key, verdict FROM qa_runs WHERE verdict LIKE 'TAMPERED%' OR verdict LIKE 'INCOMPLETE%'"):
            if not self.store.one("SELECT 1 x FROM recovery_events WHERE kind='qa-incomplete' AND target=?", (r["run_key"],)):
                out.append(self._event(trigger, "qa-incomplete", r["run_key"], "flag-not-accepted", r["verdict"]))
        deadline = float(self.sec.cfg.get("qa", {}).get("assignment_deadline_seconds", 86400))
        now = self.clock()
        for a in self.store.query("SELECT * FROM qa_assignments WHERE state='assigned'"):
            try:
                from datetime import datetime
                age = now - datetime.strptime(a["at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=__import__("datetime").timezone.utc).timestamp()
            except Exception:
                continue
            if age > deadline and not self.store.one("SELECT 1 x FROM recovery_events WHERE kind='qa-assignment-overdue' AND target=?",
                                                     (str(a["id"]),)):
                out.append(self._event(trigger, "qa-assignment-overdue", str(a["id"]), "notify", "incomplete"))
                self.sec.gateway.publish("recovery", "human-required",
                                         f"QA assignment {a['id']} ({a['suite']}) has no independent result yet",
                                         mission_id=a["mission_id"])
        return out

    def events(self, limit: int = 100) -> list[dict]:
        return self.store.query("SELECT * FROM recovery_events ORDER BY id DESC LIMIT ?", (limit,))


def _unused():  # keep json import meaningful for type checkers
    return json
