"""Module F: Browser integration (observe-only, user-authorized).

The original Arena Chat Exporter and Smart Notifier were not recovered
(missing inputs MI-02/MI-03). This module defines the local event contract
that an exporter/notifier (or the bundled userscript template) uses.

Boundaries
- Disabled by default. Requires a per-install pairing key (stored in the state
  directory, never in source) and an allow-listed Origin.
- Accepts *events* and *user-initiated exports* only. There is no endpoint that
  drives a browser, clicks, solves or bypasses anything. CAPTCHA events only
  raise a human-intervention request.
- Exported conversation text is untrusted data: written to the archive inbox
  and processed by the normal ingestion (secret scan, injection flags).
"""

from __future__ import annotations

import hmac
import re
import secrets
import time
from collections import deque
from pathlib import Path

from .security import audit_append
from .util import sha256_bytes, utc_now, write_exclusive

EVENT_KINDS = {"generation-started", "generation-completed", "captcha-detected", "human-required", "export",
               "error", "heartbeat"}
REF_RE = re.compile(r"^[A-Za-z0-9._\-]{1,80}$")


class BrowserError(Exception):
    pass


def ensure_pairing_key(state_dir: Path) -> Path:
    path = Path(state_dir) / "browser-pairing.key"
    if not path.exists():
        write_exclusive(path, secrets.token_urlsafe(32).encode(), 0o600)
    return path


class BrowserBridge:
    def __init__(self, store, cfg: dict, state_dir: Path, inbox: Path, events, missions=None):
        b = cfg["browser"]
        self.enabled = bool(b.get("enabled"))
        self.origins = set(b.get("allowed_origins", []))
        self.rate = int(b.get("rate_per_minute", 60))
        self.max_export = int(b.get("max_export_bytes", 2_000_000))
        self.store = store
        self.state_dir = Path(state_dir)
        self.inbox = Path(inbox)
        self.events = events
        self.missions = missions
        self.window = deque()
        self.key_path = ensure_pairing_key(self.state_dir)

    def _check(self, origin: str | None, key: str | None):
        if not self.enabled:
            raise BrowserError("browser integration disabled")
        from .security import SecretFormatError, header_token_ok, load_text_secret
        try:  # RC2.3 (D4 neighbour): same validated loader as operator.token
            expected = load_text_secret(self.key_path)
        except (OSError, SecretFormatError):
            raise BrowserError("pairing key file is missing or malformed; stop, delete it and restart") from None
        if not key or not header_token_ok(key) or not hmac.compare_digest(key.encode("ascii"), expected.encode("ascii")):
            raise BrowserError("invalid pairing key")
        if self.origins and origin not in self.origins:
            raise BrowserError("origin not allowed")
        now = time.monotonic()
        while self.window and now - self.window[0] > 60:
            self.window.popleft()
        if len(self.window) >= self.rate:
            raise BrowserError("rate limited")
        self.window.append(now)

    def handle(self, origin: str | None, key: str | None, event: dict) -> dict:
        self._check(origin, key)
        kind = event.get("kind")
        if kind not in EVENT_KINDS:
            raise BrowserError("unknown event kind")
        ref = str(event.get("conversation_ref", "unknown"))
        if not REF_RE.match(ref):
            raise BrowserError("invalid conversation_ref")
        mission_id = event.get("mission_id")
        payload_sha = None
        result = {"accepted": True, "kind": kind}
        if kind == "export":
            if not event.get("user_initiated"):
                raise BrowserError("exports must be user-initiated")
            text = event.get("text", "")
            data = text.encode("utf-8")
            if not data or len(data) > self.max_export:
                raise BrowserError("export size out of bounds")
            payload_sha = sha256_bytes(data)
            name = f"browser-export-{ref}-{int(time.time())}-{payload_sha[:8]}.md"
            header = f"<!-- source: browser export; origin={origin}; untrusted=true; sha256={payload_sha} -->\n"
            write_exclusive(self.inbox / name, header.encode() + data, 0o600)
            result["inbox_file"] = name
            self.events("file-received", f"browser export {ref}", mission_id)
        elif kind == "captcha-detected":
            self.events("captcha", f"CAPTCHA on {origin} ({ref}) — human action required; Secretary will not interact",
                        mission_id)
            self._human(mission_id, "captcha detected")
        elif kind == "human-required":
            self.events("human-required", f"human action requested on {origin} ({ref})", mission_id)
            self._human(mission_id, "human required (browser)")
        elif kind == "generation-completed":
            self.events("mission-completed", f"generation completed on {origin} ({ref})", mission_id)
        elif kind == "generation-started":
            self.events("agent-working", f"generation started on {origin} ({ref})", mission_id)
        elif kind == "error":
            self.events("error", f"browser error on {origin} ({ref})", mission_id)
        with self.store.tx() as db:
            db.execute("INSERT INTO browser_events (kind, origin, conversation_ref, payload_sha256, at) VALUES (?,?,?,?,?)",
                       (kind, origin, ref, payload_sha, utc_now()))
            audit_append(db, "browser", "browser." + kind, ref, {"origin": origin, "sha256": payload_sha})
        return result

    def _human(self, mission_id, reason):
        if not (self.missions and mission_id):
            return
        try:
            m = self.missions.get(mission_id)
            if m["state"] in ("running", "assigned", "temporarily-unobservable"):
                self.missions.transition(mission_id, "waiting-human", "system", reason)
        except Exception:
            pass
