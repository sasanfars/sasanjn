"""Module G: AQ-PET companion engine.

The engine only decides *which state* is current. Appearance (labels, emoji,
colours, CSS animation hooks) and sound (tone or file) come from a theme JSON
that can be replaced without touching the engine.
"""

from __future__ import annotations

import json
from pathlib import Path

from .util import epoch, utc_now

PRIORITY = {
    "critical-defect": 90, "captcha": 85, "human-required": 80, "error-disconnect": 70,
    "mission-completed": 50, "archive-verified": 40, "file-received": 30, "agent-working": 20, "idle": 0,
}
EVENT_TO_STATE = {
    "critical-defect": "critical-defect", "captcha": "captcha", "human-required": "human-required",
    "error": "error-disconnect", "disconnect": "error-disconnect", "mission-completed": "mission-completed",
    "archive-verified": "archive-verified", "file-received": "file-received", "agent-working": "agent-working",
}
STICKY = {"critical-defect", "captcha", "human-required"}  # stay until acknowledged

DEFAULT_THEME = {
    "name": "default-orb",
    "states": {s: {"label": s.replace("-", " ").title(), "emoji": "•", "color": "#888", "animation": "pulse",
                   "sound": None} for s in PRIORITY},
}


class ThemeError(Exception):
    pass


def load_theme(path: Path | None) -> dict:
    if not path or not Path(path).is_file():
        return DEFAULT_THEME
    theme = json.loads(Path(path).read_text(encoding="utf-8"))
    states = theme.get("states")
    if not isinstance(states, dict) or set(PRIORITY) - set(states):
        raise ThemeError("theme must define every PET state")
    for name, st in states.items():
        snd = st.get("sound")
        if snd is not None:
            if snd.get("type") == "tone":
                if not (50 <= int(snd.get("freq", 0)) <= 4000 and 20 <= int(snd.get("ms", 0)) <= 3000):
                    raise ThemeError(f"invalid tone for {name}")
            elif snd.get("type") == "file":
                sp = str(snd.get("path", ""))
                if not sp or "://" in sp or ".." in sp.replace("\\", "/").split("/") or sp.startswith(("/", "\\")) \
                        or (len(sp) > 1 and sp[1] == ":"):
                    raise ThemeError("sound files must be local, relative paths")
            else:
                raise ThemeError("unknown sound type")
    return theme


class Pet:
    def __init__(self, store, theme: dict, decay_seconds: float = 600, sound_enabled: bool = True):
        self.store = store
        self.theme = theme
        self.decay = decay_seconds
        self.sound_enabled = sound_enabled

    def on_event(self, kind: str, cause: str = "") -> str | None:
        state = EVENT_TO_STATE.get(kind)
        if not state:
            return None
        with self.store.tx() as db:
            db.execute("INSERT INTO pet_events (state, cause, at_epoch, at) VALUES (?,?,?,?)",
                       (state, cause[:300], epoch(), utc_now()))
        return state

    def current(self, now: float | None = None) -> dict:
        now = now if now is not None else epoch()
        rows = self.store.query("SELECT * FROM pet_events WHERE acknowledged=0 ORDER BY id DESC LIMIT 200")
        best, best_row = "idle", None
        for r in rows:
            if r["state"] not in STICKY and now - r["at_epoch"] > self.decay:
                continue
            if PRIORITY[r["state"]] > PRIORITY[best]:
                best, best_row = r["state"], r
        look = dict(self.theme["states"].get(best, {}))
        if not self.sound_enabled:
            look["sound"] = None
        return {"state": best, "cause": best_row["cause"] if best_row else "", "event_id": best_row["id"] if best_row else None,
                "appearance": look, "theme": self.theme.get("name")}

    def acknowledge(self, state: str | None = None) -> int:
        with self.store.tx() as db:
            if state:
                cur = db.execute("UPDATE pet_events SET acknowledged=1 WHERE state=? AND acknowledged=0", (state,))
            else:
                cur = db.execute("UPDATE pet_events SET acknowledged=1 WHERE acknowledged=0")
            return cur.rowcount

    def history(self, limit: int = 50) -> list[dict]:
        return self.store.query("SELECT * FROM pet_events ORDER BY id DESC LIMIT ?", (limit,))
