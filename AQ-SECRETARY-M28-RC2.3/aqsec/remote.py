"""Module N: Secure Remote Control (device pairing + signed, replay-proof requests).

Threat model and controls
- No unauthenticated endpoint except one-time pairing, which needs an operator-issued
  code (50-bit, hashed at rest, 5-minute TTL, global attempt limit).
- Encrypted transport: non-loopback binding requires TLS (enforced by config.load),
  or an operator-managed private tunnel to a loopback bind (WireGuard/Tailscale).
- Device keys are never stored: key = HMAC(master, device_id); master is a 0600 file.
  A leaked state DB alone therefore does not let anyone sign requests.
- Every request: HMAC-SHA256 over method, path+query, timestamp, nonce, session, body hash.
  Clock-skew window + per-device nonce store => replayed requests are rejected.
- Sessions expire (default 1 h); device credentials expire (default 30 days); revocation
  invalidates the device and all of its sessions immediately.
- Scopes per device; sensitive actions need an explicit second, separately signed
  confirmation bound to (device, action, params) and valid for 90 s, single use.
- Actions listed in remote.remote_denied_actions can only be decided on the desktop.
- Lockout after repeated failures; every decision is audited (actor remote:<device>).
- No remote desktop control and no browser debugging port: browser viewing is a
  read-only screenshot through the Browser Controller.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from .security import audit_append
from .util import canonical_json, utc_now, write_exclusive

SCOPES = {"view", "notifications", "approve", "missions.control", "estop", "browser.view"}
ACTION_SCOPE = {
    "status": "view", "missions": "view", "agents": "view", "approvals": "view", "notifications": "notifications",
    "notification.receipt": "notifications", "settings.update": "notifications",
    "mission.pause": "missions.control", "mission.resume": "missions.control", "challenge.recheck": "missions.control",
    "approval.decide": "approve", "estop": "estop", "browser.screenshot": "browser.view",
}
# Sensitive => explicit confirmation step. Safe-direction actions (pause, emergency stop) are immediate.
SENSITIVE = {"approval.decide", "mission.resume"}
DESKTOP_ONLY = {"estop.clear", "remote.pair", "remote.revoke", "permissions.change"}
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class RemoteError(Exception):
    def __init__(self, message: str, status: int = 403):
        super().__init__(message)
        self.status = status


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def canonical_request(method: str, path: str, ts: str, nonce: str, session: str, body: bytes) -> bytes:
    return "\n".join([method.upper(), path, ts, nonce, session, body_hash(body)]).encode()


def sign(key_b64: str, method: str, path: str, ts: str, nonce: str, session: str, body: bytes) -> str:
    key = base64.urlsafe_b64decode(key_b64 + "=" * (-len(key_b64) % 4))
    return hmac.new(key, canonical_request(method, path, ts, nonce, session, body), hashlib.sha256).hexdigest()


class Remote:
    def __init__(self, store, cfg: dict, state_dir: Path, permissions, clock=time.time):
        self.store = store
        self.cfg = cfg["remote"]
        self.enabled = bool(self.cfg["enabled"])
        self.permissions = permissions
        self.clock = clock
        self.master_path = Path(state_dir) / "remote" / "master.key"
        if not self.master_path.exists():
            write_exclusive(self.master_path, secrets.token_bytes(32), 0o600)
        self._master = self.master_path.read_bytes()
        from .security import master_key_problem
        if master_key_problem(self._master):  # RC2.3 (D4 neighbour): exactly 32 bytes, not degenerate
            raise RemoteError("remote master key file is invalid", 500)

    def _device_key(self, device_id: str) -> bytes:
        return hmac.new(self._master, b"device:" + device_id.encode(), hashlib.sha256).digest()

    def _security(self, db, kind: str, detail: dict, severity: str = "warning"):
        db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                   (kind, severity, json.dumps(detail)[:1000], utc_now()))

    # -- pairing (operator side) ------------------------------------------------------
    def create_pairing(self, actor: str, scopes: list[str] | None = None) -> dict:
        if not self.permissions.allowed(actor, "remote.pair"):
            raise RemoteError("not permitted")
        scopes = sorted(set(scopes or self.cfg["default_scopes"]))
        if not scopes or set(scopes) - SCOPES:
            raise RemoteError("invalid scopes", 400)
        raw = "".join(secrets.choice(ALPHABET) for _ in range(10))
        code = f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"
        now = self.clock()
        with self.store.tx() as db:
            db.execute("INSERT INTO remote_pairing (code_hash, scopes, created_by, expires_epoch, created_at) VALUES (?,?,?,?,?)",
                       (hashlib.sha256(raw.encode()).hexdigest(), json.dumps(scopes), actor,
                        now + float(self.cfg["pairing_ttl_seconds"]), utc_now()))
            audit_append(db, actor, "remote.pairing.create", "", {"scopes": scopes})
        # The code is shown once to the operator (desktop UI/CLI); it is never logged.
        return {"code": code, "scopes": scopes, "expires_in": int(self.cfg["pairing_ttl_seconds"])}

    def pair(self, code: str, device_name: str) -> dict:
        """Unauthenticated, one-time. Returns the device key exactly once."""
        if not self.enabled:
            raise RemoteError("remote access is disabled", 404)
        name = str(device_name or "").strip()[:60]
        if not name:
            raise RemoteError("device name required", 400)
        raw = "".join(ch for ch in str(code or "").upper() if ch in ALPHABET)
        now = self.clock()
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM remote_pairing WHERE code_hash=?", (hashlib.sha256(raw.encode()).hexdigest(),)).fetchone()
            ok = row and not row["used"] and row["expires_epoch"] > now and row["attempts"] < int(self.cfg["pairing_max_attempts"])
            if not ok:
                # Brute-force protection: every failure counts against all outstanding codes.
                # (committed before raising - raising inside tx() would roll the counter back)
                db.execute("UPDATE remote_pairing SET attempts=attempts+1 WHERE used=0")
                self._security(db, "remote-pairing-failed", {"device_name": name})
        if not ok:
            raise RemoteError("invalid or expired pairing code", 401)
        with self.store.tx() as db:
            device_id = "dev-" + secrets.token_hex(8)
            if db.execute("UPDATE remote_pairing SET used=1 WHERE code_hash=? AND used=0", (row["code_hash"],)).rowcount != 1:
                raise RemoteError("invalid or expired pairing code", 401)  # lost a race for the same code
            settings = {"sleep": {"enabled": False, "start": "23:00", "end": "07:00", "utc_offset_minutes": 0},
                        "min_priority": "low", "sound": "default"}
            db.execute("INSERT INTO remote_devices (device_id, name, scopes, settings, expires_epoch, paired_at) VALUES (?,?,?,?,?,?)",
                       (device_id, name, row["scopes"], json.dumps(settings),
                        now + float(self.cfg["device_ttl_days"]) * 86400, utc_now()))
            audit_append(db, "remote:" + device_id, "remote.paired", name, {"scopes": json.loads(row["scopes"])})
        return {"device_id": device_id, "device_key": _b64(self._device_key(device_id)),
                "scopes": json.loads(row["scopes"]), "session_ttl": int(self.cfg["session_ttl_seconds"])}

    def revoke(self, device_id: str, actor: str) -> dict:
        if not self.permissions.allowed(actor, "remote.revoke"):
            raise RemoteError("not permitted")
        with self.store.tx() as db:
            cur = db.execute("UPDATE remote_devices SET revoked=1 WHERE device_id=?", (device_id,))
            if cur.rowcount != 1:
                raise RemoteError("unknown device", 404)
            db.execute("UPDATE remote_sessions SET revoked=1 WHERE device_id=?", (device_id,))
            db.execute("UPDATE gw_deliveries SET status='revoked' WHERE target=? AND status IN ('queued','deferred','sent')",
                       ("mobile:" + device_id,))
            audit_append(db, actor, "remote.revoke", device_id, {})
        return {"device_id": device_id, "revoked": True}

    def devices(self) -> list[dict]:
        rows = self.store.query("SELECT device_id, name, scopes, settings, revoked, failures, locked_until, expires_epoch,"
                                " paired_at, last_seen_at FROM remote_devices ORDER BY paired_at DESC")
        for r in rows:
            r["scopes"], r["settings"] = json.loads(r["scopes"]), json.loads(r["settings"])
        return rows

    def device(self, device_id: str) -> dict:
        r = self.store.one("SELECT * FROM remote_devices WHERE device_id=?", (device_id,))
        if not r:
            raise RemoteError("unknown device", 401)
        r["scopes"], r["settings"] = json.loads(r["scopes"]), json.loads(r["settings"])
        return r

    # -- request verification --------------------------------------------------------------
    def verify(self, method: str, path: str, headers, body: bytes, require_session: bool = True) -> dict:
        if not self.enabled:
            raise RemoteError("remote access is disabled", 404)
        device_id = headers.get("X-AQ-Device") or ""
        ts, nonce = headers.get("X-AQ-Ts") or "", headers.get("X-AQ-Nonce") or ""
        session, sig = headers.get("X-AQ-Session") or "", headers.get("X-AQ-Sig") or ""
        now = self.clock()
        row = self.store.one("SELECT * FROM remote_devices WHERE device_id=?", (device_id,))
        reason = None
        if not row:
            reason = "unknown-device"
        elif row["revoked"]:
            reason = "revoked-device"
        elif row["expires_epoch"] <= now:
            reason = "expired-device"
        elif row["locked_until"] > now:
            reason = "locked-device"
        elif not (8 <= len(nonce) <= 64) or not ts.isdigit() or abs(now - int(ts)) > float(self.cfg["clock_skew_seconds"]):
            reason = "stale-or-malformed"
        else:
            expected = hmac.new(self._device_key(device_id), canonical_request(method, path, ts, nonce, session, body),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig):
                reason = "bad-signature"
        if reason is None and require_session:
            s = self.store.one("SELECT * FROM remote_sessions WHERE session_id=?", (session,))
            if not s or s["device_id"] != device_id or s["revoked"] or s["expires_epoch"] <= now:
                reason = "invalid-session"
        with self.store.tx() as db:
            if reason is None:
                try:
                    db.execute("INSERT INTO remote_nonces VALUES (?,?,?)", (device_id, nonce, now))
                except Exception:
                    reason = "replay"
            db.execute("DELETE FROM remote_nonces WHERE at_epoch<?", (now - 4 * float(self.cfg["clock_skew_seconds"]),))
            if reason is not None:
                self._security(db, "remote-auth-rejected", {"device": device_id[:40], "reason": reason, "path": path[:100]})
                if row and reason in ("bad-signature", "replay", "invalid-session", "stale-or-malformed"):
                    failures = row["failures"] + 1
                    locked = now + float(self.cfg["lockout_seconds"]) if failures >= int(self.cfg["max_failures"]) else 0
                    db.execute("UPDATE remote_devices SET failures=?, locked_until=? WHERE device_id=?",
                               (0 if locked else failures, locked, device_id))
            else:
                db.execute("UPDATE remote_devices SET failures=0, last_seen_at=? WHERE device_id=?", (utc_now(), device_id))
        if reason is not None:
            raise RemoteError("request rejected: " + reason, 401)
        return self.device(device_id)

    def open_session(self, device: dict) -> dict:
        sid = secrets.token_urlsafe(24)
        ttl = float(self.cfg["session_ttl_seconds"])
        with self.store.tx() as db:
            db.execute("INSERT INTO remote_sessions VALUES (?,?,?,?,?)", (sid, device["device_id"], self.clock() + ttl, 0, utc_now()))
            audit_append(db, "remote:" + device["device_id"], "remote.session.open", "", {})
        return {"session": sid, "expires_in": int(ttl)}

    def close_session(self, device: dict, session: str) -> None:
        with self.store.tx() as db:
            db.execute("UPDATE remote_sessions SET revoked=1 WHERE session_id=? AND device_id=?", (session, device["device_id"]))

    # -- authorization + confirmation ------------------------------------------------------
    def check_scope(self, device: dict, action: str) -> None:
        if action in DESKTOP_ONLY:
            raise RemoteError(f"{action} is only available on the desktop")
        scope = ACTION_SCOPE.get(action)
        if scope is None:
            raise RemoteError("unknown remote action", 400)
        if scope not in device["scopes"]:
            with self.store.tx() as db:
                self._security(db, "remote-scope-denied", {"device": device["device_id"], "action": action})
            raise RemoteError(f"device lacks scope '{scope}'")

    def request_confirmation(self, device: dict, action: str, params: dict, summary: str) -> dict:
        cid = secrets.token_urlsafe(18)
        ttl = float(self.cfg["confirm_ttl_seconds"])
        with self.store.tx() as db:
            db.execute("INSERT INTO remote_confirms VALUES (?,?,?,?,?,?,?)",
                       (cid, device["device_id"], action, canonical_json(params), self.clock() + ttl, 0, utc_now()))
            audit_append(db, "remote:" + device["device_id"], "remote.confirm.request", action, {"params": params})
        return {"confirm_required": True, "confirm_id": cid, "action": action, "summary": summary, "expires_in": int(ttl)}

    def consume_confirmation(self, device: dict, confirm_id: str) -> tuple[str, dict]:
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM remote_confirms WHERE confirm_id=?", (confirm_id,)).fetchone()
            ok = bool(row) and row["device_id"] == device["device_id"] and not row["used"] and row["expires_epoch"] > self.clock()
            if ok:
                ok = db.execute("UPDATE remote_confirms SET used=1 WHERE confirm_id=? AND used=0", (confirm_id,)).rowcount == 1
            if ok:
                audit_append(db, "remote:" + device["device_id"], "remote.confirm.accept", row["action"], {})
            else:
                self._security(db, "remote-confirm-rejected", {"device": device["device_id"]})
        if not ok:
            raise RemoteError("confirmation invalid, expired or already used", 409)
        return row["action"], json.loads(row["params"])

    def update_settings(self, device: dict, settings: dict) -> dict:
        cur = dict(device["settings"])
        sleep = settings.get("sleep")
        if sleep is not None:
            from .gateway import _parse_hhmm
            if not isinstance(sleep, dict):
                raise RemoteError("invalid sleep settings", 400)
            _parse_hhmm(sleep.get("start", "23:00"))
            _parse_hhmm(sleep.get("end", "07:00"))
            off = int(sleep.get("utc_offset_minutes", 0))
            if not -840 <= off <= 840:
                raise RemoteError("invalid utc offset", 400)
            cur["sleep"] = {"enabled": bool(sleep.get("enabled")), "start": sleep.get("start", "23:00"),
                            "end": sleep.get("end", "07:00"), "utc_offset_minutes": off,
                            "until_epoch": float(sleep.get("until_epoch") or 0)}
        if "min_priority" in settings:
            if settings["min_priority"] not in ("low", "normal", "high", "critical"):
                raise RemoteError("invalid min_priority", 400)
            cur["min_priority"] = settings["min_priority"]
        if "sound" in settings:
            snd = str(settings["sound"])
            if snd not in ("default", "soft", "alarm", "chime", "off"):
                raise RemoteError("invalid sound", 400)
            cur["sound"] = snd
        with self.store.tx() as db:
            db.execute("UPDATE remote_devices SET settings=? WHERE device_id=?", (json.dumps(cur), device["device_id"]))
        return cur
