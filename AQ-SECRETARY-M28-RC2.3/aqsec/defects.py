"""RC2 defect register for parallel reconciliation (OpenCode Windows validation of RC1).

Fields: defect ID, severity, affected component, reproduction procedure, raw evidence
(SHA-256 of Secretary-stored archive items), root cause, proposed correction,
regression tests, RC2 integration status (+ history, reporter, verifier, patch hash).

Rules
- Reports are untrusted data: schema-validated, credential-scanned (refused if found),
  prompt-injection heuristics only add flags. Nothing in a report triggers an action.
- Patches are never applied automatically. A submitted patch is stored as an archive
  item (hash recorded) and must be reviewed, re-implemented or applied by a human.
- 'minor' (small, compatible, single-module) fixes may be integrated after verification;
  'major' (architectural/cross-module) defects must be reviewed and corrected inside RC2
  by the RC2 engineer - status 'integrated' then also needs a non-reporter verifier.
- RC1 is never modified: integration means "fixed in RC2 source + regression test".
"""

from __future__ import annotations

import json
import re

from .security import audit_append, find_secrets, injection_flags
from .util import utc_now

SEVERITIES = ["S1-critical", "S2-major", "S3-moderate", "S4-minor"]
SCOPES = ["minor", "major"]
STATUSES = ["reported", "triaged", "reproduced", "root-caused", "fix-proposed", "fix-verified", "integrated",
            "rejected", "deferred", "duplicate"]
FLOW = {
    "reported": {"triaged", "rejected", "duplicate"},
    "triaged": {"reproduced", "rejected", "deferred", "duplicate"},
    "reproduced": {"root-caused", "deferred"},
    "root-caused": {"fix-proposed", "deferred"},
    "fix-proposed": {"fix-verified", "root-caused"},
    "fix-verified": {"integrated", "fix-proposed"},
    "deferred": {"triaged"},
    "integrated": set(), "rejected": set(), "duplicate": set(),
}
ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}-RC[12]-\d{3,4}$")


class DefectError(Exception):
    pass


class DefectRegister:
    def __init__(self, store, permissions):
        self.store = store
        self.permissions = permissions

    def _evidence_ok(self, shas: list[str]) -> list[str]:
        out = []
        for sha in shas or []:
            if not self.store.one("SELECT 1 x FROM archive_items WHERE sha256=? AND status IN ('stored','duplicate','quarantined')", (sha,)):
                raise DefectError(f"raw evidence {str(sha)[:16]}... is not a Secretary-hashed archive item")
            out.append(sha)
        return out

    def report(self, d: dict, actor: str, source: str) -> dict:
        if not self.permissions.allowed(actor, "defect.report"):
            raise DefectError("not permitted: defect.report")
        raw = json.dumps(d, ensure_ascii=False)
        if find_secrets(raw):
            raise DefectError("defect report contains credential-like content; refused (redact and resubmit)")
        did = str(d.get("defect_id", ""))
        if not ID_RE.match(did):
            raise DefectError("defect_id must look like OC-RC1-001 / ARENA-RC2-001")
        sev, scope = d.get("severity"), d.get("scope", "minor")
        if sev not in SEVERITIES or scope not in SCOPES:
            raise DefectError("invalid severity/scope")
        for k in ("title", "component", "reproduction"):
            if not str(d.get(k, "")).strip():
                raise DefectError(f"{k} required")
        tests = [str(t)[:200] for t in d.get("regression_tests", [])][:50]
        evidence = self._evidence_ok(d.get("raw_evidence", []))
        now = utc_now()
        flags = injection_flags(raw)
        hist = [{"at": now, "by": actor, "to": "reported", "note": f"source={source}"}]
        with self.store.tx() as db:
            if db.execute("SELECT 1 FROM rc_defects WHERE defect_id=?", (did,)).fetchone():
                raise DefectError("defect id already registered (submit an update instead)")
            db.execute("INSERT INTO rc_defects VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (did, str(d["title"])[:300], sev, str(d["component"])[:100], scope, str(d["reproduction"])[:5000],
                        json.dumps(evidence), str(d.get("root_cause", ""))[:3000] or None,
                        str(d.get("proposed_correction", ""))[:3000] or None, json.dumps(tests), "reported", source[:40],
                        actor, None, d.get("patch_sha256"), json.dumps(flags), json.dumps(hist), now, now))
            audit_append(db, actor, "defect.report", did, {"severity": sev, "scope": scope, "flags": flags})
        return self.get(did)

    def update(self, did: str, actor: str, to_status: str | None = None, note: str = "", **fields) -> dict:
        if not self.permissions.allowed(actor, "defect.update"):
            raise DefectError("not permitted: defect.update")
        d = self.get(did)
        sets = {}
        for k in ("root_cause", "proposed_correction"):
            if fields.get(k):
                sets[k] = str(fields[k])[:3000]
        if fields.get("regression_tests"):
            sets["regression_tests"] = json.dumps([str(t)[:200] for t in fields["regression_tests"]][:50])
        if fields.get("raw_evidence"):
            sets["raw_evidence"] = json.dumps(sorted(set(d["raw_evidence"]) | set(self._evidence_ok(fields["raw_evidence"]))))
        if fields.get("scope") in SCOPES:
            sets["scope"] = fields["scope"]
        if fields.get("severity") in SEVERITIES:
            sets["severity"] = fields["severity"]
        if to_status:
            if to_status not in FLOW.get(d["rc2_status"], set()):
                raise DefectError(f"status {d['rc2_status']} -> {to_status} not allowed")
            if to_status == "fix-proposed" and not (sets.get("proposed_correction") or d["proposed_correction"]):
                raise DefectError("a proposed correction is required")
            if to_status == "fix-verified":
                tests = json.loads(sets.get("regression_tests") or json.dumps(d["regression_tests"]))
                if not tests:
                    raise DefectError("fix-verified requires at least one regression test")
                if fields.get("verified_by", actor) == d["reported_by"]:
                    raise DefectError("verifier must be independent of the reporter")
                sets["verified_by"] = fields.get("verified_by", actor)
            if to_status == "integrated" and not (d["verified_by"] or sets.get("verified_by")):
                raise DefectError("integration requires an independent verification")
            sets["rc2_status"] = to_status
        hist = d["history"] + [{"at": utc_now(), "by": actor, "to": to_status or d["rc2_status"], "note": note[:300]}]
        sets.update(history=json.dumps(hist), updated_at=utc_now())
        cols = ", ".join(f"{k}=?" for k in sets)
        with self.store.tx() as db:
            db.execute(f"UPDATE rc_defects SET {cols} WHERE defect_id=?", (*sets.values(), did))
            audit_append(db, actor, "defect.update", did, {"to": to_status, "note": note[:200]})
        return self.get(did)

    def import_report(self, data: dict, actor: str, source: str = "opencode") -> dict:
        if not isinstance(data, dict) or not isinstance(data.get("defects"), list):
            raise DefectError("expected {defects: [...]}")
        ok, errors = [], []
        for d in data["defects"][:200]:
            try:
                ok.append(self.report(d, actor, source)["defect_id"])
            except DefectError as exc:
                errors.append({"defect_id": str(d.get("defect_id", "?"))[:40], "error": str(exc)})
        return {"registered": ok, "rejected": errors}

    def get(self, did: str) -> dict:
        r = self.store.one("SELECT * FROM rc_defects WHERE defect_id=?", (did,))
        if not r:
            raise DefectError("unknown defect")
        for k in ("raw_evidence", "regression_tests", "flags", "history"):
            r[k] = json.loads(r[k]) if r[k] else []
        return r

    def list(self) -> list[dict]:
        return [self.get(r["defect_id"]) for r in self.store.query("SELECT defect_id FROM rc_defects ORDER BY created_at")]

    def summary(self) -> dict:
        rows = self.store.query("SELECT rc2_status, scope, COUNT(*) n FROM rc_defects GROUP BY rc2_status, scope")
        open_major = self.store.one("SELECT COUNT(*) n FROM rc_defects WHERE scope='major' AND rc2_status NOT IN"
                                    " ('integrated','rejected','duplicate')")["n"]
        return {"by_status": rows, "open_major": open_major, "rc2_release_blocked": open_major > 0}
