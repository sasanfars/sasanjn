"""AQ-M28-MULTI-SECRETARY-FOUNDATION: synthetic concurrent validation workflow (mission §8).

Runs the full demonstration against a THROWAWAY state directory:
  SEC-01 evaluates synthetic API capability results
  SEC-02 coordinates synthetic product acceptance
  SEC-03 manages a synthetic development mission
  SEC-04 classifies synthetic research information
  SEC-00 coordinates the four departments and produces a consolidated report

Verified: mission routing, no duplicate assignments, permission isolation,
memory isolation, shared resource coordination, restart recovery, evidence
preservation, emergency stop, no unauthorized cross-department access.

Everything is mock-only. The demo writes a JSON evidence file plus a human
readable log; SHA-256s are recorded for the delivery evidence pack.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

from .errors import ArtifactConflict, DuplicateMission, KernelStopped, PermissionDenied, ScopeViolation
from .kernel import DEFAULT_PROFILES, Kernel
from .util_ext import canonical_json, sha256_hex, utc_now
from .version import MISSION_ID, SCOPE, __version__

AGENTS_SEED_PATH = DEFAULT_PROFILES.parent / "agents.seed.json"


def _agents_seed() -> list[dict]:
    return json.loads(AGENTS_SEED_PATH.read_text(encoding="utf-8"))["agents"]


def run(evidence_dir: Path, keep_state: bool = False) -> dict:
    started = time.time()
    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    log_lines: list[str] = []
    checks: dict[str, dict] = {}

    def log(msg: str) -> None:
        line = f"[{utc_now()}] {msg}"
        log_lines.append(line)
        print(line, flush=True)

    def step(name: str, ok: bool, detail) -> None:
        checks[name] = {"pass": bool(ok), "detail": detail}
        log(f"{'PASS' if ok else 'FAIL'} {name}: {json.dumps(detail, default=str)[:220]}")

    state_dir = Path(tempfile.mkdtemp(prefix="msec-demo-")) if not keep_state else evidence_dir / "demo-state"
    log(f"mission {MISSION_ID} version {__version__} scope {SCOPE}")
    log(f"state dir: {state_dir}")

    # -- 0. kernel bootstrap + shared agent registry -------------------------------------
    k = Kernel(state_dir)
    seeded = k.seed_agents(_agents_seed())
    log(f"shared agent registry seeded: {seeded} agents (manual/mock channels, not operationally connected)")

    # -- 1. four departments submit concurrently ------------------------------------------
    t0 = time.time()
    m1 = k.submit_mission("sec-01", "AQ-SEC01-APIEVAL-001", "Synthetic API capability evaluation",
                          "api.evaluate", {"candidates": [
                              {"provider": "mock-alpha", "model": "alpha-mini", "capability": "summarize", "score": 0.72},
                              {"provider": "mock-beta", "model": "beta-coder", "capability": "summarize", "score": 0.88},
                              {"provider": "mock-gamma", "model": "gamma-vision", "capability": "vision", "score": 0.64}]})
    m2 = k.submit_mission("sec-02", "AQ-SEC02-ACCEPT-001", "SpendGate synthetic acceptance",
                          "product.acceptance",
                          {"product": "SpendGate", "suite": "synthetic-regression", "passed": False,
                           "defect_id": "SG-MSEC-001", "severity": "S3-moderate"})
    m3 = k.submit_mission("sec-03", "AQ-SEC03-DEV-001", "QUANTIX synthetic build step",
                          "dev.build", {"project": "QUANTIX", "step": 1, "steps": 3})
    m4 = k.submit_mission("sec-04", "AQ-SEC04-KNOW-001", "Synthetic research classification",
                          "info.classify",
                          {"title": "Vector store benchmark note",
                           "content": "Synthetic research note about sqlite-vec vs qdrant benchmarks",
                           "source": "synthetic-research", "register_as_idea": True})
    submit_s = time.time() - t0
    log(f"4 department missions submitted in {submit_s:.3f}s (shared bounded pool, "
        f"max_workers={k.profiles.runtime['max_workers']})")

    routed = {"SEC-01": m1["dept"] == "api-intelligence", "SEC-02": m2["dept"] == "commercial-product",
              "SEC-03": m3["dept"] == "product-development", "SEC-04": m4["dept"] == "knowledge-innovation"}
    step("mission-routing", all(routed.values()), routed)

    # duplicate prevention (same idempotency key twice)
    try:
        k.submit_mission("sec-01", "AQ-SEC01-APIEVAL-001", "Synthetic API capability evaluation",
                         "api.evaluate", {})
        step("no-duplicate-assignments", False, "duplicate was NOT refused")
    except DuplicateMission as exc:
        step("no-duplicate-assignments", True, str(exc))

    # cross-department submission refused (SEC-03 tries an SEC-02 handler)
    try:
        k.submit_mission("sec-03", "AQ-SEC03-WRONG-001", "wrong department", "product.acceptance", {})
        step("cross-department-submit-refused", False, "submit was NOT refused")
    except (ScopeViolation, PermissionDenied) as exc:
        step("cross-department-submit-refused", True, str(exc))

    # -- 2. drain the shared pool (bounded concurrency) --------------------------------------
    drain = k.run_until_quiet(deadline_s=120)
    step("shared-resource-coordination", drain["unfinished"] == 0, drain)

    # SEC-01 recommendation using its own evaluation results
    k.submit_mission("sec-01", "AQ-SEC01-RECO-001", "Model recommendation for dev mission",
                     "api.recommend", {"capability": "summarize"})
    k.run_until_quiet(deadline_s=30)
    reco = k.queues.get_mission("AQ-SEC01-RECO-001")
    reco_result = json.loads(reco["result"]) if reco.get("result") else {}
    step("model-recommendation", reco["state"] == "completed" and reco_result.get("recommendation"),
         reco_result.get("recommendation") or reco["state"])

    # -- 3. write-conflict prevention between departments -------------------------------------
    conflict_ok = False
    try:
        k.perms.claim(k.store, "sec-03", "product:spendgate")  # owned by SEC-02 via profile
    except ArtifactConflict:
        conflict_ok = True
    cid = k.record_conflict("artifact-write", "product:spendgate", "SEC-03", "SEC-02",
                            "SEC-03 attempted to claim a SEC-02 product artifact (blocked)")
    step("write-conflict-prevented", conflict_ok,
         {"artifact": "product:spendgate", "owner": "SEC-02", "blocked_claim": "SEC-03", "conflict_id": cid})

    # SEC-00 escalates the conflict to the owner (approval requested, never self-decided)
    k.submit_mission("sec-00", "AQ-SEC00-CONFLICT-001", "Resolve conflict", "conflict.resolve",
                     {"conflict_id": cid})
    k.run_until_quiet(deadline_s=30)
    pending = k.approvals.pending()
    step("conflict-escalated-to-owner",
         any(a["action"] == "conflict.resolve" for a in pending),
         {"pending_approvals": [a["action"] for a in pending]})

    # -- 4. permission isolation probes -----------------------------------------------------
    probes = {}
    try:
        k.memory.propose_knowledge("sec-03", "hostile write", "SEC-03 must not propose knowledge",
                                   "probe", approver=k.approvals)
        probes["sec03_propose_knowledge_denied"] = False
    except ScopeViolation:
        probes["sec03_propose_knowledge_denied"] = True
    try:
        k.perms.require("sec-02", "resources.allocate")
        probes["sec02_resource_allocate_denied"] = False
    except PermissionDenied:
        probes["sec02_resource_allocate_denied"] = True
    try:
        k.governor.estop_clear("sec-00")
        probes["non_operator_estop_clear_denied"] = False
    except KernelStopped:
        probes["non_operator_estop_clear_denied"] = True
    probes["sec02_reads_sec04_private_memory_denied"] = k.memory.read_private("sec-02", "sec-04:info:anything") is None
    step("permission-isolation", all(probes.values()), probes)

    # memory isolation: rows are department-filtered by construction
    sec04_rows = k.memory.list_private("sec-04")
    sec02_rows = k.memory.list_private("sec-02")
    step("memory-isolation",
         len(sec04_rows) >= 1 and all(r["dept"] == "knowledge-innovation" for r in sec04_rows)
         and all(r["dept"] == "commercial-product" for r in sec02_rows),
         {"sec04_rows": len(sec04_rows), "sec02_rows": len(sec02_rows)})

    # shared knowledge requires owner approval (registration pending until consumed)
    kn_before = k.memory.knowledge_status()
    step("knowledge-owner-approval-gated", kn_before["counts"].get("proposed", 0) >= 1, kn_before)
    pending_idea = k.store.one("SELECT id FROM approvals WHERE action='knowledge.register' AND state='pending'"
                               " ORDER BY id DESC LIMIT 1")
    kn_registered = False
    if pending_idea:
        k.approvals.decide(int(pending_idea["id"]), True, "operator", "demo: owner registers the idea")
        title = "Vector store benchmark note"
        content = "Synthetic research note about sqlite-vec vs qdrant benchmarks"
        entry_id = "KN-" + sha256_hex(f"{title}\n{content}")[:12].upper()
        res = k.memory.register_knowledge(entry_id, int(pending_idea["id"]))
        kn_registered = res["status"] == "approved"
    kn_after = k.memory.knowledge_status()
    step("knowledge-registered-after-owner-approval", kn_registered, kn_after)

    # -- 5. restart recovery -------------------------------------------------------------------
    mid_flight = k.submit_mission("sec-03", "AQ-SEC03-DEV-002", "QUANTIX synthetic build (recovery probe)",
                                  "dev.build", {"project": "QUANTIX", "step": 2, "steps": 3})
    k.queues.lease_jobs({p.dept: p.max_concurrent for p in k.profiles.secretaries.values()}, 10)
    # simulate a crash: leased jobs stay 'running' in the durable DB; a fresh kernel "restarts"
    k2 = Kernel(state_dir)
    recovered = k2.recovery_report["requeued_missions"]
    k2.run_until_quiet(deadline_s=60)
    completed_after = k2.queues.get_mission("AQ-SEC03-DEV-002")["state"] == "completed"
    step("restart_recovery", mid_flight["mission_id"] in recovered and completed_after,
         {"requeued": recovered, "completed_after_restart": completed_after})

    # -- 6. emergency stop ----------------------------------------------------------------------
    k2.emergency_stop("sec-00", "demo: emergency stop drill")
    try:
        k2.submit_mission("sec-01", "AQ-SEC01-ESTOP-001", "must be refused", "api.evaluate", {})
        estop_block = False
    except KernelStopped:
        estop_block = True
    try:
        k2.emergency_clear("sec-00")
        estop_clear_denied = False
    except KernelStopped:
        estop_clear_denied = True
    k2.emergency_clear("operator")
    step("emergency-stop", estop_block and estop_clear_denied,
         {"submit_refused": estop_block, "clear_by_secretary_denied": estop_clear_denied,
          "cleared_by_operator": True})

    # -- 7. evidence preservation + audit chain ---------------------------------------------------
    evidence = k2.evidence()
    head = k2.audit_head()
    step("evidence-preservation", len(evidence) >= 6 and head["ok"],
         {"evidence_rows": len(evidence), "audit_ok": head["ok"], "audit_entries": head.get("entries")})

    # consolidated report by SEC-00 (cross-department summary)
    k2.submit_mission("sec-00", "AQ-SEC00-REPORT-001", "Consolidated multi-secretary report",
                      "report.consolidate", {})
    k2.run_until_quiet(deadline_s=30)
    report_row = k2.store.one("SELECT report_id, evidence_sha256 FROM ms_reports ORDER BY at DESC LIMIT 1")
    step("consolidated-report", report_row is not None,
         dict(report_row) if report_row else "no report")

    # no unauthorized cross-department access (final probe set over all pairs)
    cross = []
    for principal, other_dept in (("sec-01", "commercial-product"), ("sec-02", "api-intelligence"),
                                  ("sec-03", "coordination"), ("sec-04", "product-development")):
        try:
            k2.perms.require(principal, "mission.create", target_dept=other_dept)
            cross.append({"principal": principal, "dept": other_dept, "denied": False})
        except PermissionDenied:
            cross.append({"principal": principal, "dept": other_dept, "denied": True})
    step("no-unauthorized-cross-department-access", all(c["denied"] for c in cross), cross)

    # -- 8. write evidence artifacts ------------------------------------------------------------
    duration = time.time() - started
    all_passed = all(c["pass"] for c in checks.values())
    out = {"mission_id": MISSION_ID, "version": __version__, "scope": SCOPE,
           "mode": "isolated-mock-only", "synthetic": True,
           "state_dir": str(state_dir), "started": utc_now(), "duration_seconds": round(duration, 3),
           "checks": checks, "all_passed": all_passed,
           "audit": k2.audit_head(), "evidence_rows": len(k2.evidence())}
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    json_path = evidence_dir / f"multisec-demo-{stamp}.json"
    log_path = evidence_dir / f"multisec-demo-{stamp}.log"
    json_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    log(f"evidence written: {json_path} / {log_path}")
    log(f"RESULT: {'ALL CHECKS PASSED' if all_passed else 'FAILURES PRESENT'} "
        f"({sum(1 for c in checks.values() if c['pass'])}/{len(checks)})")
    k2.close()
    if not keep_state:
        import shutil
        shutil.rmtree(state_dir, ignore_errors=True)
    return out


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("deliverables/evidence")
    result = run(target)
    sys.exit(0 if result["all_passed"] else 1)
