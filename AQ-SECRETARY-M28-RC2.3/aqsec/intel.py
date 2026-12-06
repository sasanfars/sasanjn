"""Replaceable intelligence layer + read-only Model-Router view.

The Secretary's logic never depends on a specific model. Providers implement
`summarize`, `classify`, `advise_model`. The default is a deterministic,
offline mock. Model output is always labelled `unverified-model-output` and
can never be recorded as evidence or used as an authorization.

Model-Router V1.4 is read through its SQLite databases in read-only mode
(`mode=ro`), so budget/health counters are never mutated. Ranking/recommend
needs Model-Radar, which is a missing input (MI-01) -> RADAR_UNAVAILABLE.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path


class MockProvider:
    name = "mock-deterministic"

    def summarize(self, text: str, limit: int = 400) -> dict:
        sentences = re.split(r"(?<=[.!?؟])\s+", (text or "").strip())
        summary = " ".join(sentences[:3])[:limit]
        return {"provider": self.name, "summary": summary, "label": "unverified-model-output"}

    def classify(self, text: str) -> dict:
        t = (text or "").lower()
        if any(w in t for w in ("captcha", "verify you are human")):
            label = "human-required"
        elif any(w in t for w in ("fail", "error", "traceback", "exception")):
            label = "defect-report"
        elif any(w in t for w in ("completed", "done", "pass")):
            label = "completion-claim"
        else:
            label = "general"
        return {"provider": self.name, "class": label, "label": "unverified-model-output"}

    def advise_model(self, task: str, router: "RouterView") -> dict:
        return router.advise(task)


PROVIDERS = {"mock": MockProvider}


def get_provider(name: str):
    cls = PROVIDERS.get(name)
    if not cls:
        raise ValueError(f"unknown intelligence provider: {name} (available: {sorted(PROVIDERS)})")
    return cls()


def register_provider(name: str, cls) -> None:
    """Extension point: a future provider must implement summarize/classify/advise_model."""
    for method in ("summarize", "classify", "advise_model"):
        if not callable(getattr(cls, method, None)):
            raise TypeError(f"provider missing {method}")
    PROVIDERS[name] = cls


class RouterView:
    def __init__(self, router_dir: str | None):
        self.dir = Path(router_dir) if router_dir else None

    def _ro(self, name: str):
        path = self.dir / name
        if not path.is_file():
            raise FileNotFoundError(name)
        return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)

    def status(self) -> dict:
        if not self.dir:
            return {"available": False, "reason": "model_router_dir not configured"}
        out = {"available": True, "mode": "OFFLINE_MOCK_ONLY (read-only view)", "network_requests": 0}
        try:
            with self._ro("router_budget.sqlite3") as db:
                db.row_factory = sqlite3.Row
                out["budget_limits"] = [dict(r) for r in db.execute("SELECT * FROM provider_limits ORDER BY provider")]
                out["usage_entries"] = db.execute("SELECT COUNT(*) FROM usage_log").fetchone()[0]
        except Exception as exc:
            out["budget_error"] = exc.__class__.__name__
        try:
            with self._ro("router_health.sqlite3") as db:
                db.row_factory = sqlite3.Row
                out["health"] = [dict(r) for r in db.execute("SELECT * FROM provider_state ORDER BY provider")]
        except Exception as exc:
            out["health_error"] = exc.__class__.__name__
        radar = self.dir / "radar.sqlite3"
        out["radar"] = "present" if radar.is_file() else "RADAR_UNAVAILABLE (missing input MI-01)"
        return out

    def advise(self, task: str) -> dict:
        st = self.status()
        if not st.get("available"):
            return {"advice": None, "reason": st.get("reason"), "label": "unverified-model-output"}
        if "RADAR_UNAVAILABLE" in st.get("radar", ""):
            return {"advice": None, "reason": "RADAR_UNAVAILABLE", "budget": st.get("budget_limits"),
                    "note": "Recommendation is advisory only and never an execution authorization.",
                    "label": "unverified-model-output"}
        return {"advice": None, "reason": "radar present; ranking delegated to Model-Router MCP (not invoked offline)",
                "label": "unverified-model-output"}
