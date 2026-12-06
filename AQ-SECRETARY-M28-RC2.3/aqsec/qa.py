"""Module H: QA coordination over the existing AQ QA Adapter V1.

No replacement test engine. The Secretary:
- imports sealed QA Adapter runs and re-verifies them independently
  (SHA256SUMS of every file + SEAL.json manifest hash + agent claims never trusted);
- runs the adapter only with an approved, single-use approval and only with
  `--authorize-run` when that approval exists;
- keeps test assignments, a known-defect register, property-based-testing
  evidence (Hypothesis / fast-check) and the release-blocker gate.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from .security import audit_append
from .util import hash_file, is_reparse_or_link, path_has_reparse, sha256_bytes, utc_now

DEFECT_STATUSES = {"open", "fixed", "verified", "wontfix", "platform-limitation"}
SEVERITIES = {"critical", "high", "medium", "low"}
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class QAError(Exception):
    pass


HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Files that may drive a verdict. At least one must be present AND listed in the seal.
VERDICT_INPUTS = ("run.json", "error.json")
SEAL_FILES = {"SHA256SUMS.txt", "SEAL.json"}
MAX_SEALED_FILES = 20000


def _walk_run_dir(base: Path) -> tuple[set[str], list[str]]:
    """Every regular file below base (POSIX rel paths), plus any link/reparse findings.

    Links/junctions are never followed. `workspace/` is excluded exactly like the
    QA Adapter V1 sealer/verifier (`verify_sealed_dir`) excludes it."""
    files, links = set(), []
    stack = [base]
    while stack:
        current = stack.pop()
        for entry in os.scandir(current):
            p = Path(entry.path)
            rel = p.relative_to(base).as_posix()
            if rel == "workspace" or rel.startswith("workspace/"):
                continue
            if is_reparse_or_link(p):
                links.append(rel)
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(p)
            elif entry.is_file(follow_symlinks=False):
                files.add(rel)
                if len(files) > MAX_SEALED_FILES:
                    raise QAError("sealed run has too many files")
    return files, links


def verify_sealed_run(run_dir: Path) -> dict:
    """Re-verify a QA Adapter V1 sealed run with the adapter's own contract (fail closed).

    RC2.1 (OPENCODE-RC1-001 / W-MAJOR-01): RC1/RC2 read run.json even when the manifest
    did not list it, so an unsealed result could drive PASS-VERIFIED. Now:
    - manifest lines must be `<64 lowercase hex>  <rel>` (two spaces), no duplicates;
    - entries may not escape the run dir, be absolute, contain backslashes or be links;
    - every file in the run dir (except SHA256SUMS.txt, SEAL.json, workspace/) must be
      listed - unlisted files are rejected (adapter: 'evidence-unlisted-files');
    - no link/junction/reparse point anywhere in the run dir;
    - the verdict input (run.json, else error.json) must be listed in the seal;
    - SEAL.json `files` must equal the number of manifest entries.
    """
    run_dir = Path(run_dir)
    sums = run_dir / "SHA256SUMS.txt"
    seal_path = run_dir / "SEAL.json"
    base_info = {"seal_ok": False, "sums_ok": False, "files": 0, "mismatches": [], "manifest_sha256": None,
                 "run_id": None, "mission_id": None, "synthetic": None, "status": "UNVERIFIED", "exit_code": None}
    if is_reparse_or_link(run_dir) or not run_dir.is_dir():
        return base_info | {"error": "run dir missing or is a link/reparse point"}
    if not (sums.is_file() and seal_path.is_file()) or is_reparse_or_link(sums) or is_reparse_or_link(seal_path):
        return base_info | {"error": "missing SHA256SUMS.txt or SEAL.json"}
    raw = sums.read_bytes()
    try:
        seal = json.loads(seal_path.read_text(encoding="utf-8"))
        if not isinstance(seal, dict):
            raise ValueError("seal is not an object")
    except (ValueError, UnicodeDecodeError):
        return base_info | {"error": "SEAL.json unreadable"}
    seal_ok = seal.get("manifest_sha256") == sha256_bytes(raw) and seal.get("schema") == "aq-qa-seal/1"
    problems: list[str] = []
    listed: dict[str, str] = {}
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        lines, problems = [], ["manifest not utf-8"]
    for line in lines:
        if not line.strip():
            continue
        digest, sep, rel = line.partition("  ")
        if not sep or not HEX64_RE.match(digest) or not rel:
            problems.append("malformed manifest line")
            continue
        parts = rel.split("/")
        if (rel.startswith("/") or "\\" in rel or ":" in rel or any(x in ("", ".", "..") for x in parts)
                or rel in SEAL_FILES):
            problems.append(rel + " (unsafe manifest path)")
            continue
        if rel in listed:
            problems.append(rel + " (duplicate manifest entry)")
            continue
        listed[rel] = digest
    try:
        actual, links = _walk_run_dir(run_dir)
    except (OSError, QAError) as exc:
        actual, links = set(), [f"walk failed: {exc.__class__.__name__}"]
    problems += [rel + " (link or reparse point)" for rel in links]
    for rel, digest in listed.items():
        target = run_dir.joinpath(*rel.split("/"))
        if rel not in actual or path_has_reparse(target, stop=run_dir):
            problems.append(rel)
        elif hash_file(target)[0] != digest:
            problems.append(rel)
    unlisted = sorted(actual - set(listed) - SEAL_FILES)
    problems += [rel + " (unlisted)" for rel in unlisted]
    verdict_input = next((name for name in VERDICT_INPUTS if name in actual), None)
    if verdict_input is None:
        problems.append("no verdict input (run.json/error.json)")
    elif verdict_input not in listed:
        problems.append(verdict_input + " (verdict input not sealed)")
    sums_ok = not problems and len(listed) == seal.get("files")
    if not problems and len(listed) != seal.get("files"):
        problems.append("SEAL.json file count mismatch")
    info = {"seal_ok": seal_ok, "sums_ok": sums_ok, "files": len(listed), "mismatches": problems[:20],
            "manifest_sha256": seal.get("manifest_sha256"), "run_id": seal.get("run_id"),
            "mission_id": seal.get("mission_id"), "synthetic": seal.get("synthetic"), "verdict_input": verdict_input}
    # Only sealed, verified content may drive the verdict.
    if not (seal_ok and sums_ok):
        return info | {"status": "UNVERIFIED", "exit_code": None}
    try:
        doc = json.loads((run_dir / verdict_input).read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("verdict input is not an object")
    except (ValueError, UnicodeDecodeError):
        return info | {"sums_ok": False, "mismatches": (problems + [verdict_input + " (unparseable)"])[:20],
                       "status": "UNVERIFIED", "exit_code": None}
    if verdict_input == "run.json":
        agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
        info.update({"status": doc.get("status"), "exit_code": doc.get("exit_code"),
                     "claims_trusted": agent.get("claims_trusted"), "agent_claims": agent.get("agent_claims"),
                     "checks": doc.get("checks")})
    else:
        info.update({"status": doc.get("status") or doc.get("reason") or "ERROR", "exit_code": doc.get("exit_code")})
    return info


class QA:
    def __init__(self, store, permissions, approvals, adapter_dir: str | None, cfg: dict, events=None, memory=None):
        self.store = store
        self.permissions = permissions
        self.approvals = approvals
        self.adapter_dir = Path(adapter_dir) if adapter_dir else None
        self.cfg = cfg.get("qa", {})
        self.events = events or (lambda *a, **k: None)
        self.memory = memory

    def adapter_status(self) -> dict:
        if not self.adapter_dir:
            return {"available": False, "reason": "qa_adapter_dir not configured"}
        ok = (self.adapter_dir / "qa_adapter.py").is_file() and (self.adapter_dir / "qa-policy.json").is_file()
        return {"available": ok, "dir": str(self.adapter_dir), "exec_enabled": bool(self.cfg.get("allow_adapter_exec"))}

    # -- sealed run import -------------------------------------------------------
    def import_run(self, run_dir: Path, actor: str, mission_id: str | None = None) -> dict:
        if not self.permissions.allowed(actor, "qa.submit"):
            raise QAError("not permitted")
        info = verify_sealed_run(run_dir)
        if not info.get("seal_ok") or not info.get("sums_ok"):
            verdict = "TAMPERED-OR-INCOMPLETE"
        elif info.get("claims_trusted") is True:
            verdict = "REJECTED-CLAIMS-TRUSTED"
        elif info.get("status") == "PASSED" and info.get("exit_code") == 0:
            verdict = "PASS-VERIFIED"
        else:
            verdict = f"FAIL-VERIFIED:{info.get('status')}"
        key = f"{info.get('mission_id') or 'unknown'}/{info.get('run_id') or Path(run_dir).name}/{(info.get('manifest_sha256') or '')[:16]}"
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO qa_runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (key, info.get("run_id") or Path(run_dir).name, mission_id or info.get("mission_id"),
                        str(info.get("status")), info.get("exit_code"), int(bool(info.get("seal_ok"))),
                        int(bool(info.get("sums_ok"))), info.get("files"), info.get("manifest_sha256"), str(run_dir),
                        verdict, json.dumps({k: info.get(k) for k in ("mismatches", "agent_claims", "checks")})[:8000],
                        utc_now()))
            audit_append(db, actor, "qa.import", key, {"verdict": verdict})
        if verdict.startswith("TAMPERED"):
            self.events("critical-defect", f"QA evidence failed verification: {key}", mission_id)
        if self.memory and info.get("manifest_sha256") and verdict != "TAMPERED-OR-INCOMPLETE":
            try:
                self.memory.record_verified_evidence(f"qa-run {key}", str(run_dir), info["manifest_sha256"],
                                                     "aq-qa-seal/1 + SHA256SUMS re-verified", mission_id)
            except Exception:
                pass
        return {"run_key": key, "verdict": verdict, **info}

    # -- adapter execution (approved, synthetic only) ---------------------------
    def request_run(self, actor: str, policy: str, target: str, test_profile: str, agent: str, run_id: str) -> int:
        if not RUN_ID_RE.match(run_id):
            raise QAError("invalid run id")
        return self.approvals.request("qa.adapter.run", {"policy": policy, "target": target, "test_profile": test_profile,
                                                         "agent": agent, "run_id": run_id}, actor)

    def execute_approved(self, approval_id: int, timeout: int = 600) -> dict:
        st = self.adapter_status()
        if not st["available"] or not st["exec_enabled"]:
            raise QAError("adapter execution not enabled")
        ap = self.approvals.consume(approval_id, "qa.adapter.run")
        p = ap["params"]
        python = self.cfg.get("python") or "python"
        argv = [python, "-B", str(self.adapter_dir / "qa_adapter.py"), "--policy", p["policy"], "--target", p["target"],
                "--test-profile", p["test_profile"], "--agent", p["agent"], "--run-id", p["run_id"], "--authorize-run"]
        proc = subprocess.run(argv, cwd=str(self.adapter_dir), capture_output=True, timeout=timeout, shell=False)
        out = proc.stdout.decode("utf-8", errors="replace")[-20000:]
        try:
            payload = json.loads(out)
        except ValueError:
            payload = {"raw_tail": out[-2000:]}
        with self.store.tx() as db:
            audit_append(db, "operator", "qa.adapter.run", p["run_id"], {"exit": proc.returncode})
        return {"exit_code": proc.returncode, "result": payload}

    # -- assignments -------------------------------------------------------------
    def assign(self, mission_id: str, suite: str, assignee: str, reviewer: str, actor: str) -> dict:
        if assignee == reviewer:
            raise QAError("reviewer must differ from assignee")
        if not self.permissions.allowed(actor, "mission.assign"):
            raise QAError("not permitted")
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO qa_assignments (mission_id, suite, assignee, reviewer, state, at)"
                             " VALUES (?,?,?,?,?,?)", (mission_id, suite, assignee, reviewer, "assigned", utc_now()))
            audit_append(db, actor, "qa.assign", mission_id, {"suite": suite, "assignee": assignee, "reviewer": reviewer})
            return {"id": cur.lastrowid}

    def record_independent_result(self, assignment_id: int, actor: str, run_key: str) -> dict:
        a = self.store.one("SELECT * FROM qa_assignments WHERE id=?", (assignment_id,))
        if not a:
            raise QAError("unknown assignment")
        if actor != a["reviewer"]:
            raise QAError("only the designated independent reviewer may record the result")
        run = self.store.one("SELECT * FROM qa_runs WHERE run_key=?", (run_key,))
        if not run or not (run["seal_ok"] and run["sums_ok"]):
            raise QAError("result must reference a verified sealed run")
        state = "passed" if run["verdict"] == "PASS-VERIFIED" else "failed"
        with self.store.tx() as db:
            db.execute("UPDATE qa_assignments SET state=?, result_ref=? WHERE id=?", (state, run_key, assignment_id))
            audit_append(db, actor, "qa.result", str(assignment_id), {"state": state, "run": run_key})
        return {"id": assignment_id, "state": state}

    # -- defects ----------------------------------------------------------------
    def upsert_defect(self, d: dict, actor: str) -> dict:
        if d.get("status") not in DEFECT_STATUSES or d.get("severity") not in SEVERITIES:
            raise QAError("invalid defect status/severity")
        if not re.match(r"^[A-Z0-9][A-Z0-9\-_.]{1,63}$", d.get("defect_id", "")):
            raise QAError("invalid defect id")
        with self.store.tx() as db:
            db.execute("INSERT INTO defects VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(defect_id) DO UPDATE SET"
                       " title=excluded.title, severity=excluded.severity, status=excluded.status,"
                       " release_blocker=excluded.release_blocker, evidence=excluded.evidence, updated_at=excluded.updated_at",
                       (d["defect_id"], d["title"][:300], d.get("product", "unknown"), d["severity"], d["status"],
                        int(bool(d.get("release_blocker"))), json.dumps(d.get("evidence", []))[:4000],
                        d.get("source", actor), utc_now()))
            audit_append(db, actor, "defect.upsert", d["defect_id"], {"status": d["status"]})
        if d["severity"] == "critical" and d["status"] == "open":
            self.events("critical-defect", f"{d['defect_id']}: {d['title'][:80]}", None)
        return self.store.one("SELECT * FROM defects WHERE defect_id=?", (d["defect_id"],))

    def seed_defects(self, defects: list[dict]) -> int:
        n = 0
        for d in defects:
            if not self.store.one("SELECT 1 x FROM defects WHERE defect_id=?", (d["defect_id"],)):
                self.upsert_defect(d, "seed")
                n += 1
        return n

    def defects(self) -> list[dict]:
        return self.store.query("SELECT * FROM defects ORDER BY release_blocker DESC, severity, defect_id")

    def release_gate(self, product: str) -> dict:
        blockers = self.store.query("SELECT defect_id, title, severity, status FROM defects WHERE product=? AND"
                                    " release_blocker=1 AND status NOT IN ('verified','wontfix')", (product,))
        return {"product": product, "decision": "NO-GO" if blockers else "NO-BLOCKERS-RECORDED", "blockers": blockers,
                "note": "Absence of recorded blockers is not a release approval; owner decision required."}

    # -- PBT evidence ---------------------------------------------------------------
    def import_pbt(self, path: Path, tool: str, actor: str, product: str = "", mission_id: str | None = None) -> dict:
        if tool not in ("hypothesis", "fast-check"):
            raise QAError("tool must be hypothesis or fast-check")
        path = Path(path)
        sha, _, size = hash_file(path)
        text = path.read_bytes()[:5_000_000].decode("utf-8", errors="replace")
        summary: dict = {"bytes": size}
        result = "unknown"
        if text.lstrip().startswith("<"):
            try:
                root = ET.fromstring(text)
                suites = [root] if root.tag == "testsuite" else root.findall(".//testsuite")
                tests = sum(int(s.get("tests", 0)) for s in suites)
                fails = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
                summary.update({"format": "junit", "tests": tests, "failures": fails})
                result = "fail" if fails else ("pass" if tests else "unknown")
            except ET.ParseError:
                summary["format"] = "invalid-xml"
        else:
            falsified = ("Falsifying example" in text) if tool == "hypothesis" else bool(re.search(r"Property failed after \d+ tests?", text))
            passed = bool(re.search(r"\b(\d+) passed\b", text)) or bool(re.search(r"(?m)^OK\b", text)) or "✓" in text
            failed_count = re.search(r"\b(\d+) failed\b", text)
            summary.update({"format": "text", "falsified": falsified})
            if falsified or (failed_count and int(failed_count.group(1)) > 0):
                result = "fail"
            elif passed:
                result = "pass"
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO pbt_evidence (tool, product, mission_id, file_name, file_sha256, result, summary, at)"
                       " VALUES (?,?,?,?,?,?,?,?)", (tool, product, mission_id, path.name, sha, result, json.dumps(summary), utc_now()))
            audit_append(db, actor, "qa.pbt.import", path.name, {"tool": tool, "result": result, "sha256": sha})
        return {"tool": tool, "file_sha256": sha, "result": result, "summary": summary}

    def runs(self) -> list[dict]:
        return self.store.query("SELECT * FROM qa_runs ORDER BY at DESC LIMIT 200")

    def assignments(self) -> list[dict]:
        return self.store.query("SELECT * FROM qa_assignments ORDER BY id DESC LIMIT 200")

    def pbt(self) -> list[dict]:
        return self.store.query("SELECT * FROM pbt_evidence ORDER BY id DESC LIMIT 200")
