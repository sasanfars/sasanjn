"""Module R: AQ-API-POOL readiness (selection, budget, health, failover) - NO provider calls.

The owner is testing real AI APIs separately (AQ-API-POOL). This module only
prepares the Secretary to consume that work:

- Provider catalogue from a JSON file (no credentials: `auth_ref` names where the
  owner's secret lives, e.g. an OS credential-manager entry; the value is never read).
- Capability-based, authorized-only model selection with data-classification limits.
- Daily / monthly budget units enforced from a local usage ledger.
- Health tracking with a circuit breaker; failover only among providers that both
  allow it, and never for policy refusals.
- `invoke()` executes ONLY the built-in mock transport. Any real transport raises
  ProviderInvocationDisabled. Results are labelled unverified-model-output.
- `import_pool_results()` ingests the owner's own AQ-API-POOL test results
  (untrusted JSON, validated) instead of duplicating that research.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from .security import audit_append, find_secrets, injection_flags
from .util import utc_now

CAPABILITIES = {"text", "code", "vision", "embedding", "long-context", "tools", "reasoning"}
CLASSES = ["L0", "L1", "L2", "L3"]


class PoolError(Exception):
    pass


class ProviderInvocationDisabled(PoolError):
    pass


class BudgetExceeded(PoolError):
    pass


def _validate_provider(p: dict) -> dict:
    if not isinstance(p, dict) or not str(p.get("id", "")).replace("-", "").replace("_", "").isalnum():
        raise PoolError("provider id invalid")
    if find_secrets(json.dumps(p)):
        raise PoolError(f"provider {p.get('id')}: credential-like value in catalogue")
    caps = set(p.get("capabilities", []))
    if caps - CAPABILITIES:
        raise PoolError(f"provider {p['id']}: unknown capability")
    for m in p.get("models", []):
        if set(m.get("capabilities", [])) - CAPABILITIES:
            raise PoolError(f"provider {p['id']}: model capability unknown")
    for c in p.get("data_classes_allowed", []):
        if c not in CLASSES:
            raise PoolError("invalid data class")
    transport = p.get("transport", "none")
    if transport not in ("none", "mock"):
        # Real transports are not part of RC2; a catalogue may name them for planning only.
        p = dict(p, transport_planned=transport, transport="none")
    return {"id": p["id"], "display": p.get("display", p["id"]), "capabilities": sorted(caps),
            "models": p.get("models", []), "authorized": bool(p.get("authorized", False)),
            "failover_allowed": bool(p.get("failover_allowed", False)), "priority": int(p.get("priority", 100)),
            "data_classes_allowed": p.get("data_classes_allowed", ["L1"]), "transport": p.get("transport", "none"),
            "transport_planned": p.get("transport_planned"), "auth_ref": p.get("auth_ref", ""),
            "budget": {"daily_units": float(p.get("budget", {}).get("daily_units", 0)),
                       "monthly_units": float(p.get("budget", {}).get("monthly_units", 0))},
            "paid": bool(p.get("paid", True))}


class ApiPool:
    def __init__(self, store, cfg: dict, resolve, clock=time.time):
        self.store = store
        self.cfg = cfg["api_pool"]
        self.clock = clock
        self.providers: dict[str, dict] = {}
        path = resolve(self.cfg["file"]) if self.cfg.get("file") else None
        if path and Path(path).is_file():
            self.load(json.loads(Path(path).read_text(encoding="utf-8")))

    def load(self, data: dict) -> int:
        provs = {}
        for p in data.get("providers", []):
            v = _validate_provider(p)
            provs[v["id"]] = v
        self.providers = provs
        return len(provs)

    # -- health --------------------------------------------------------------------------
    def _health(self, pid: str) -> dict:
        r = self.store.one("SELECT * FROM api_health WHERE provider=?", (pid,))
        return r or {"provider": pid, "consecutive_failures": 0, "open_until": 0, "last_ok": None, "last_error": None}

    def healthy(self, pid: str) -> bool:
        return self._health(pid)["open_until"] <= self.clock()

    def record_result(self, pid: str, ok: bool, error_kind: str = "") -> dict:
        h = self._health(pid)
        if ok:
            fails, open_until = 0, 0
        else:
            fails = h["consecutive_failures"] + 1
            open_until = self.clock() + float(self.cfg["circuit_open_seconds"]) if fails >= int(self.cfg["circuit_failures"]) else 0
        with self.store.tx() as db:
            db.execute("INSERT INTO api_health VALUES (?,?,?,?,?,?) ON CONFLICT(provider) DO UPDATE SET"
                       " consecutive_failures=excluded.consecutive_failures, open_until=excluded.open_until,"
                       " last_ok=COALESCE(excluded.last_ok, api_health.last_ok), last_error=excluded.last_error,"
                       " updated_at=excluded.updated_at",
                       (pid, fails, open_until, utc_now() if ok else None, None if ok else error_kind[:100], utc_now()))
        return self._health(pid)

    # -- budget ----------------------------------------------------------------------------
    def spent(self, pid: str) -> dict:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        d = self.store.one("SELECT COALESCE(SUM(units),0) s FROM api_usage WHERE provider=? AND day=?", (pid, now.strftime("%Y-%m-%d")))
        m = self.store.one("SELECT COALESCE(SUM(units),0) s FROM api_usage WHERE provider=? AND month=?", (pid, now.strftime("%Y-%m")))
        return {"day": d["s"], "month": m["s"]}

    def check_allowed(self, pid: str, units: float, classification: str = "L1") -> dict:
        p = self.providers.get(pid)
        if not p:
            raise PoolError("unknown provider")
        if not p["authorized"]:
            raise PoolError(f"provider {pid} is not authorized by the owner")
        if classification not in p["data_classes_allowed"]:
            raise PoolError(f"classification {classification} not allowed for {pid}")
        if not self.healthy(pid):
            raise PoolError(f"provider {pid} circuit open")
        s, b = self.spent(pid), p["budget"]
        if b["daily_units"] <= 0 or b["monthly_units"] <= 0:
            raise BudgetExceeded(f"provider {pid} has no budget")
        if s["day"] + units > b["daily_units"] or s["month"] + units > b["monthly_units"]:
            raise BudgetExceeded(f"budget exceeded for {pid}")
        return p

    # -- selection / failover ----------------------------------------------------------------
    def select(self, capability: str, classification: str = "L1", units: float = 1.0, exclude=()) -> dict:
        if capability not in CAPABILITIES:
            raise PoolError("unknown capability")
        reasons = {}
        for p in sorted(self.providers.values(), key=lambda x: (x["priority"], x["id"])):
            if p["id"] in exclude:
                continue
            models = [m for m in p["models"] if capability in m.get("capabilities", [])]
            if not models:
                reasons[p["id"]] = "capability missing"
                continue
            try:
                self.check_allowed(p["id"], units, classification)
            except PoolError as exc:
                reasons[p["id"]] = str(exc)
                continue
            return {"provider": p["id"], "model": models[0]["id"], "transport": p["transport"], "reasons_skipped": reasons}
        raise PoolError("no authorized provider available: " + json.dumps(reasons)[:400])

    def failover(self, failed: str, capability: str, classification: str = "L1", units: float = 1.0,
                 policy_refusal: bool = False) -> dict:
        p = self.providers.get(failed)
        if policy_refusal:
            raise PoolError("policy refusals are never failed over to another provider")
        if not p or not p["failover_allowed"]:
            raise PoolError(f"failover not permitted from {failed}")
        candidates = {k for k, v in self.providers.items() if not v["failover_allowed"]}
        return self.select(capability, classification, units, exclude=tuple(candidates | {failed}))

    # -- invocation (mock only) ------------------------------------------------------------------
    def invoke(self, pid: str, model: str, prompt: str, units: float = 1.0, job_id: int | None = None,
               classification: str = "L1") -> dict:
        p = self.check_allowed(pid, units, classification)
        if p["transport"] != "mock":
            raise ProviderInvocationDisabled("real provider invocation is disabled in RC2 (AQ-API-POOL pending)")
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.store.tx() as db:
            db.execute("INSERT INTO api_usage (provider, model, units, day, month, job_id, mode, at) VALUES (?,?,?,?,?,?,?,?)",
                       (pid, model, units, now.strftime("%Y-%m-%d"), now.strftime("%Y-%m"), job_id, "mock", utc_now()))
            audit_append(db, "system", "provider.invoke.mock", pid, {"model": model, "units": units})
        self.record_result(pid, True)
        return {"label": "unverified-model-output", "provider": pid, "model": model, "mode": "mock",
                "text": f"[mock:{pid}/{model}] {prompt[:120]}"}

    # -- owner's AQ-API-POOL results ---------------------------------------------------------------
    def import_pool_results(self, data: dict, actor: str) -> dict:
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise PoolError("expected {results: [...]}")
        raw = json.dumps(data)
        if find_secrets(raw):
            raise PoolError("results contain credential-like values; refused")
        applied, flags = 0, injection_flags(raw)
        for r in data["results"][:500]:
            pid = str(r.get("provider", ""))
            if pid not in self.providers:
                continue
            ok = r.get("status") == "ok"
            self.record_result(pid, ok, "" if ok else str(r.get("error_kind", "test-failure")))
            applied += 1
        with self.store.tx() as db:
            audit_append(db, actor, "api-pool.import", "", {"applied": applied, "flags": flags})
        return {"applied": applied, "injection_flags": flags, "note": "health metadata only; authorization unchanged"}

    def view(self) -> list[dict]:
        out = []
        for p in self.providers.values():
            out.append(p | {"health": self._health(p["id"]), "spent": self.spent(p["id"])})
        return out
