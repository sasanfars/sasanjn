"""Module L: AQ-CAPTCHA-HANDLER - detect security challenges, ask the human, resume safely.

Never circumvents CAPTCHA, anti-bot controls or platform restrictions:
- No solving, no third-party solver services, no token injection, no evaluate().
- The only automatic handling is for OWNER-CONTROLLED test sites that the owner has
  declared in config AND that use a vendor-documented always-pass TEST site key
  (reCAPTCHA v2 test key, hCaptcha test key, Turnstile always-pass test keys). The
  handler then performs one ordinary click on the declared widget, as a human would,
  and re-checks. Any other challenge => human intervention.

Lifecycle
  detected -> (browser lane 'blocked', mission waiting-human if it was running,
               high-priority notification to AQ-PET desktop + mobile)
  -> owner completes verification in the dedicated profile (headed/manual session)
  -> resume(): re-detect; still challenged => stays open; clear => resolved,
     lane 'ok', mission back to running (only if the handler moved it).
Browser blockage is tracked on lane 'browser'; server-side processing keeps its own
lane ('server'), so "the page is blocked" is never confused with "the agent stopped".
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from .security import audit_append
from .util import utc_now

# Vendor-documented always-pass test site keys (public test values, not secrets).
OFFICIAL_TEST_KEYS = {
    "recaptcha-v2": {"6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"},
    "hcaptcha": {"10000000-ffff-ffff-ffff-000000000001"},
    "turnstile": {"1x00000000000000000000AA", "1x00000000000000000000BB"},
}

SIGNALS = [
    # (kind, vendor, signal id, regex over snapshot text / title / url)
    ("captcha", "recaptcha", "recaptcha-frame", r"(?i)\brecaptcha\b|i'?m not a robot"),
    ("captcha", "hcaptcha", "hcaptcha-frame", r"(?i)\bhcaptcha\b"),
    ("captcha", "turnstile", "turnstile-frame", r"(?i)\bturnstile\b|challenges\.cloudflare\.com"),
    ("captcha", "generic", "verify-human", r"(?i)verify (that )?you are (a )?human|are you a robot|human verification"),
    ("security-check", "generic", "browser-check", r"(?i)checking your browser|just a moment\.\.\.|unusual traffic|security check"),
    ("access-blocked", "generic", "blocked", r"(?i)access denied|you have been blocked|403 forbidden|request blocked"),
    ("rate-limited", "generic", "rate-limit", r"(?i)too many requests|rate limit(ed)?|\b429\b"),
    ("session-expired", "generic", "session-expired", r"(?i)session (has )?expired|please (log|sign) in again|signed out"),
    ("auth-required", "generic", "login-form", r'(?i)textbox "(password|passcode)"|\bsign in to continue\b|\blog in to continue\b'),
    ("auth-required", "generic", "mfa", r"(?i)two-factor|2-step verification|verification code|one-time code"),
]
KIND_ORDER = ["captcha", "security-check", "access-blocked", "rate-limited", "session-expired", "auth-required"]


def detect(text: str, url: str = "", title: str = "") -> dict:
    hay = "\n".join([title or "", url or "", (text or "")[:200_000]])
    hits = [(k, v, sid) for k, v, sid, rx in SIGNALS if re.search(rx, hay)]
    if not hits:
        return {"kind": "none", "vendor": None, "signals": []}
    kinds = {h[0] for h in hits}
    kind = next(k for k in KIND_ORDER if k in kinds)
    vendor = next((h[1] for h in hits if h[0] == kind and h[1] != "generic"), "generic")
    return {"kind": kind, "vendor": vendor, "signals": sorted({h[2] for h in hits})}


class ChallengeError(Exception):
    pass


class ChallengeHandler:
    def __init__(self, store, cfg: dict, missions, publish, permissions):
        self.store = store
        self.cfg = cfg["challenge"]
        self.missions = missions
        self.publish = publish
        self.permissions = permissions
        self.test_sites = []
        for s in self.cfg.get("owner_test_sites", []):
            vendor, key = s.get("vendor"), s.get("sitekey")
            if key not in OFFICIAL_TEST_KEYS.get(vendor, set()):
                raise ChallengeError(f"owner_test_sites: {s.get('host')} does not use an official always-pass test key")
            if not s.get("host") or not s.get("widget_target"):
                raise ChallengeError("owner_test_sites entries need host and widget_target")
            self.test_sites.append(s)

    # -- test-key eligibility ----------------------------------------------------------------
    def test_site_for(self, url: str, vendor: str | None) -> dict | None:
        if not self.cfg.get("auto_test_challenge"):
            return None
        host = urlparse(url or "").netloc.lower()
        for s in self.test_sites:
            if s["host"].lower() == host and (vendor in (None, "generic") or s["vendor"].startswith(vendor)):
                return s
        return None

    # -- lanes ------------------------------------------------------------------------------------
    def set_lane(self, mission_id: str | None, lane: str, state: str, reason: str = "") -> None:
        if not mission_id:
            return
        with self.store.tx() as db:
            db.execute("INSERT INTO mission_lanes VALUES (?,?,?,?,?) ON CONFLICT(mission_id, lane) DO UPDATE SET"
                       " state=excluded.state, reason=excluded.reason, updated_at=excluded.updated_at",
                       (mission_id, lane, state, reason[:200], utc_now()))

    def lanes(self, mission_id: str) -> dict:
        return {r["lane"]: {"state": r["state"], "reason": r["reason"], "at": r["updated_at"]}
                for r in self.store.query("SELECT * FROM mission_lanes WHERE mission_id=?", (mission_id,))}

    # -- open / resolve ------------------------------------------------------------------------------
    def open(self, session_id: str | None, mission_id: str | None, detection: dict, url: str, mode: str = "human") -> dict:
        existing = self.store.one("SELECT * FROM challenges WHERE session_id IS ? AND state='open' ORDER BY id DESC LIMIT 1",
                                  (session_id,))
        if existing:
            return existing | {"existing": True}
        moved = 0
        if mission_id and mode == "human":
            try:
                if self.missions.get(mission_id)["state"] == "running":
                    self.missions.transition(mission_id, "waiting-human", "system",
                                             f"browser {detection['kind']} on {urlparse(url).netloc}")
                    moved = 1
            except Exception:
                pass
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO challenges (session_id, mission_id, kind, vendor, url, state, signals, mode,"
                             " moved_mission, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                             (session_id, mission_id, detection["kind"], detection.get("vendor"), (url or "")[:500], "open",
                              json.dumps(detection.get("signals", [])), mode, moved, utc_now()))
            db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                       ("security-challenge", "warning", json.dumps({"challenge": cur.lastrowid, "kind": detection["kind"],
                                                                      "host": urlparse(url or "").netloc}), utc_now()))
            audit_append(db, "system", "challenge.detected", str(cur.lastrowid),
                         {"kind": detection["kind"], "session": session_id, "mission": mission_id, "mode": mode})
        self.set_lane(mission_id, "browser", "blocked", f"{detection['kind']} - human verification required")
        if mode == "human":
            kind = "captcha" if detection["kind"] in ("captcha", "security-check") else "human-required"
            self.publish("challenge", kind,
                         f"Human verification needed: {detection['kind']} on {urlparse(url or '').netloc or 'browser'}",
                         body="Open the dedicated browser profile on the desktop and complete the check yourself. "
                              "Automation is paused for this session only; other missions continue.",
                         mission_id=mission_id, priority="high")
        return self.get(cur.lastrowid)

    def get(self, cid: int) -> dict:
        r = self.store.one("SELECT * FROM challenges WHERE id=?", (cid,))
        if not r:
            raise ChallengeError("unknown challenge")
        return r

    def open_for_session(self, session_id: str) -> dict | None:
        return self.store.one("SELECT * FROM challenges WHERE session_id=? AND state='open' ORDER BY id DESC LIMIT 1", (session_id,))

    def resolve(self, cid: int, actor: str, still_detected: dict | None) -> dict:
        """Close a challenge only after a fresh check shows it is gone."""
        if actor not in ("system",) and not self.permissions.allowed(actor, "challenge.resolve"):
            raise ChallengeError("not permitted")
        c = self.get(cid)
        if c["state"] != "open":
            return c
        if still_detected and still_detected.get("kind") != "none":
            with self.store.tx() as db:
                audit_append(db, actor, "challenge.recheck", str(cid), {"still": still_detected["kind"]})
            return c | {"still_detected": still_detected}
        with self.store.tx() as db:
            db.execute("UPDATE challenges SET state='resolved', resolved_by=?, resolved_at=? WHERE id=?", (actor, utc_now(), cid))
            audit_append(db, actor, "challenge.resolved", str(cid), {"mode": c["mode"]})
        self.set_lane(c["mission_id"], "browser", "ok", "verification completed")
        if c["moved_mission"] and c["mission_id"]:
            try:
                if self.missions.get(c["mission_id"])["state"] == "waiting-human":
                    self.missions.transition(c["mission_id"], "running", "system", "browser verification completed")
            except Exception:
                pass
        self.publish("challenge", "info", f"Verification completed ({c['kind']}); automation resumed", mission_id=c["mission_id"])
        return self.get(cid)

    def list(self, state: str | None = None) -> list[dict]:
        if state:
            return self.store.query("SELECT * FROM challenges WHERE state=? ORDER BY id DESC", (state,))
        return self.store.query("SELECT * FROM challenges ORDER BY id DESC LIMIT 200")
