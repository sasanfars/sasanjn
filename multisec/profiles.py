"""SECRETARY-PROFILES.json loader. Fail-closed: an invalid profile refuses to start.

The profile file is the single source of truth for:
- the five logical secretary identities (SEC-00 .. SEC-04) and their principals,
- department artifact ownership (write-conflict prevention),
- permission vocabulary per secretary,
- cross-secretary communication matrix,
- per-department budgets and queue limits,
- the initial product / project portfolios.
"""

from __future__ import annotations

import json
from pathlib import Path

from .errors import ProfileError

SEC_IDS = ("SEC-00", "SEC-01", "SEC-02", "SEC-03", "SEC-04")

REQUIRED_PROFILE_KEYS = ("sec_id", "dept", "principal", "title", "permissions", "owns_artifacts")
REQUIRED_RUNTIME_KEYS = ("max_workers", "queue_max_depth", "idle_deactivate_seconds")

# Actions a profile may never hold (owner/operator-only, enforced here too).
OPERATOR_ONLY = {"estop.clear", "product.release.authorize", "permissions.change", "knowledge.approve"}
# Every profile must be able to do these (otherwise the secretary cannot participate).
REQUIRED_FOR_ALL = ("mission.create", "mission.report", "message.send")


def _fail(msg: str) -> None:
    raise ProfileError(f"SECRETARY-PROFILES: {msg}")


ALLOWED_SECRETISH_KEYS = {"secretaries"}  # the five logical secretaries — not credentials


def _check_no_credentials(data, path="$") -> None:
    forbidden = ("password", "secret", "api_key", "apikey", "token", "credential", "bearer")
    if isinstance(data, dict):
        for k, v in data.items():
            low = str(k).lower()
            if low not in ALLOWED_SECRETISH_KEYS and any(part in low for part in forbidden):
                _fail(f"credential-like key not allowed: {path}.{k}")
            _check_no_credentials(v, f"{path}.{k}")
    elif isinstance(data, list):
        for i, v in enumerate(data):
            _check_no_credentials(v, f"{path}[{i}]")


class SecretaryProfile:
    def __init__(self, raw: dict):
        for key in REQUIRED_PROFILE_KEYS:
            if key not in raw:
                _fail(f"secretary missing key '{key}': {raw.get('sec_id', raw)}")
        self.sec_id = raw["sec_id"]
        self.dept = raw["dept"]
        self.principal = raw["principal"]
        self.title = raw["title"]
        self.permissions = frozenset(raw["permissions"])
        self.owns_artifacts = tuple(raw["owns_artifacts"])
        self.responsibilities = tuple(raw.get("responsibilities", ()))
        self.can_talk_to = frozenset(raw.get("can_talk_to", ()))
        self.budget = dict(raw.get("budget", {"model_units": 50.0, "tool_units": 50.0}))
        self.max_concurrent = int(raw.get("max_concurrent", 1))
        self.portfolio = dict(raw.get("portfolio", {}))
        self.simulated = bool(raw.get("simulated", True))

    def to_dict(self) -> dict:
        return {
            "sec_id": self.sec_id, "dept": self.dept, "principal": self.principal, "title": self.title,
            "permissions": sorted(self.permissions), "owns_artifacts": list(self.owns_artifacts),
            "responsibilities": list(self.responsibilities), "can_talk_to": sorted(self.can_talk_to),
            "budget": self.budget, "max_concurrent": self.max_concurrent,
            "portfolio": self.portfolio, "simulated": self.simulated,
        }


class ProfileSet:
    """Validated view over SECRETARY-PROFILES.json."""

    def __init__(self, data: dict):
        _check_no_credentials(data)
        if str(data.get("scope")) != "isolated-mock-only":
            _fail("scope must be 'isolated-mock-only' (no other mode is authorized)")
        rt = data.get("runtime", {})
        for key in REQUIRED_RUNTIME_KEYS:
            if key not in rt:
                _fail(f"runtime missing key '{key}'")
        self.runtime = {
            "max_workers": max(1, int(rt["max_workers"])),
            "queue_max_depth": max(1, int(rt["queue_max_depth"])),
            "idle_deactivate_seconds": max(0, float(rt["idle_deactivate_seconds"])),
        }
        self.mission_id = str(data.get("mission_id", ""))
        secs = data.get("secretaries")
        if not isinstance(secs, list) or len(secs) != 5:
            _fail("exactly five secretaries (SEC-00..SEC-04) are required")
        self.secretaries: dict[str, SecretaryProfile] = {}
        principals: set[str] = set()
        depts: set[str] = set()
        for raw in secs:
            p = SecretaryProfile(raw)
            if p.sec_id not in SEC_IDS:
                _fail(f"unexpected secretary id {p.sec_id}")
            if p.principal != p.sec_id.lower():
                _fail(f"{p.sec_id}: principal must be the lowercased id ({p.sec_id.lower()})")
            if p.principal in principals or p.dept in depts:
                _fail(f"duplicate principal or department: {p.principal}/{p.dept}")
            if OPERATOR_ONLY & p.permissions:
                _fail(f"{p.sec_id}: operator-only actions not allowed in profile: {sorted(OPERATOR_ONLY & p.permissions)}")
            if not set(REQUIRED_FOR_ALL) <= p.permissions:
                _fail(f"{p.sec_id}: missing required actions {sorted(set(REQUIRED_FOR_ALL) - p.permissions)}")
            for talk in p.can_talk_to:
                if talk not in SEC_IDS:
                    _fail(f"{p.sec_id}: invalid can_talk_to target {talk}")
            principals.add(p.principal)
            depts.add(p.dept)
            self.secretaries[p.sec_id] = p
        self.by_principal = {p.principal: p for p in self.secretaries.values()}
        self.by_dept = {p.dept: p for p in self.secretaries.values()}
        # communication matrix must be symmetric-declared (targets exist; bus re-checks at send time)
        self.knowledge_owner = str(data.get("knowledge_owner", "SEC-04"))
        if self.knowledge_owner not in self.secretaries:
            _fail("knowledge_owner must be one of SEC-00..SEC-04")
        self._raw = data

    @classmethod
    def from_file(cls, path: str | Path) -> "ProfileSet":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProfileError(f"cannot read profile file {path}: {exc}") from exc
        return cls(data)

    def profile_for(self, principal: str) -> SecretaryProfile | None:
        return self.by_principal.get(str(principal))

    def seed_locks(self) -> list[tuple[str, str, str]]:
        """(artifact_key, dept, source) rows for the initial ownership registry."""
        rows = []
        for p in self.secretaries.values():
            for key in p.owns_artifacts:
                rows.append((key, p.dept, "profile"))
        return rows

    def to_dict(self) -> dict:
        return {
            "mission_id": self.mission_id, "scope": "isolated-mock-only",
            "runtime": self.runtime, "knowledge_owner": self.knowledge_owner,
            "secretaries": [p.to_dict() for p in self.secretaries.values()],
        }
