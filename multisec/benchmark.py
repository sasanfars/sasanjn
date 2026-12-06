"""Resource consumption measurement for 1, 3 and 5 logical secretary profiles.

Design (mission §6): each run is a FRESH subprocess so RSS peak (VmHWM) and CPU
time are attributable to exactly one kernel configuration. Phases per run:
  1. bootstrap: import + kernel init + N secretaries seeded
  2. idle: activated departments doing nothing for `idle_seconds`
  3. load: `jobs_per_dept` synthetic jobs per department through the shared
     bounded pool
All numbers come from the OS (resource.getrusage / /proc), not from claims.
Mock-only; no provider calls; no threads left behind (pool shutdown).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

COUNTS_DEFAULT = (1, 3, 5)

RUNNER = r'''
import json, resource, sys, time
sys.path.insert(0, {pkg_root!r})
from pathlib import Path
from multisec.kernel import Kernel
from multisec.util_ext import utc_now
from aqsec.ops import rss_mb

state = Path({state!r}); profiles = Path({profiles!r})
n_depts = {n_depts}; jobs = {jobs}; idle_s = {idle}

t0 = time.process_time(); w0 = time.time()
k = Kernel(state, profiles)
boot_cpu = time.process_time() - t0; boot_wall = time.time() - w0
boot_rss = rss_mb()

sec_ids = ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-00"][:n_depts]
if n_depts == 1:
    sec_ids = ["SEC-01"]
elif n_depts == 3:
    sec_ids = ["SEC-01", "SEC-02", "SEC-03"]

KIND = {{"SEC-01": ("api.evaluate", {{"candidates": [{{"provider": "mock-alpha", "model": "alpha-mini",
        "capability": "summarize", "score": 0.72}}, {{"provider": "mock-beta", "model": "beta-coder",
        "capability": "summarize", "score": 0.88}}]}}),
        "SEC-02": ("product.acceptance", {{"product": "SpendGate", "passed": True}}),
        "SEC-03": ("dev.build", {{"project": "QUANTIX", "step": 1, "steps": 1}}),
        "SEC-04": ("info.classify", {{"title": "t", "content": "synthetic research content", "source": "synthetic"}}),
        "SEC-00": ("report.consolidate", {{}})}}

# activate the departments by submitting one job each, then idle
ns = lambda sid: sid.replace("-", "")
for i, sid in enumerate(sec_ids):
    k.submit_mission(sid.lower(), f"AQ-{{ns(sid)}}-BENCH-IDLE", f"bench idle", KIND[sid][0], dict(KIND[sid][1]))
k.run_until_quiet(deadline_s=60)
idle0 = time.time()
time.sleep(idle_s)
idle_wall = time.time() - idle0
idle_rss = rss_mb()

# load phase: jobs jobs per department. The benchmark measures throughput/footprint, so it
# tops up budgets and queue caps first (governor gates are covered by dedicated tests).
with k.store.tx() as db:
    db.execute("UPDATE ms_budgets SET model_units_max = 1000000, tool_units_max = 1000000")
k.queues.max_depth = jobs * len(sec_ids) + 10
w0 = time.time(); t0 = time.process_time()
for sid in sec_ids:
    for j in range(jobs):
        k.submit_mission(sid.lower(), f"AQ-{{ns(sid)}}-BENCH-{{j:03d}}", f"bench {{j}}", KIND[sid][0], dict(KIND[sid][1]))
submit_wall = time.time() - w0
w0 = time.time()
res = k.run_until_quiet(deadline_s=600)
drain_wall = time.time() - w0
cpu_total = time.process_time()
peak_rss = rss_mb()
hwm_kb = None
try:
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith("VmHWM"):
                hwm_kb = int(line.split()[1]); break
except OSError:
    pass
with k.store.tx() as db:
    done = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE state='done'").fetchone()["c"]
    failed = db.execute("SELECT COUNT(*) c FROM ms_jobs WHERE state='failed'").fetchone()["c"]
    ev = db.execute("SELECT COUNT(*) c FROM ms_evidence").fetchone()["c"]
    conns = k.store.stats["connections_opened"]
out = {{"n_depts": n_depts, "jobs_per_dept": jobs,
        "boot": {{"cpu_s": round(boot_cpu, 4), "wall_s": round(boot_wall, 4), "rss_mb": boot_rss}},
        "idle": {{"wall_s": round(idle_wall, 3), "rss_mb": idle_rss}},
        "submit": {{"wall_s": round(submit_wall, 4)}},
        "drain": {{"wall_s": round(drain_wall, 4), "jobs_done": done, "jobs_failed": failed,
                   "unfinished": res["unfinished"]}},
        "total": {{"cpu_s": round(cpu_total, 4), "peak_rss_mb": (hwm_kb / 1024) if hwm_kb else peak_rss,
                   "evidence_rows": ev, "store_connections": conns}},
        "throughput_jobs_per_s": round(done / drain_wall, 3) if drain_wall > 0 else None,
        "cpu_per_job_ms": round(cpu_total * 1000 / done, 3) if done else None}}
k.close()
print("BENCH" + json.dumps(out))
'''


def _run_one(pkg_root: Path, profiles: Path, state: Path, n_depts: int, jobs: int, idle_s: float) -> dict:
    script = RUNNER.format(pkg_root=str(pkg_root), profiles=str(profiles), state=str(state),
                           n_depts=n_depts, jobs=jobs, idle=idle_s)
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=900)
    for line in proc.stdout.splitlines():
        if line.startswith("BENCH"):
            return json.loads(line[5:])
    raise RuntimeError(f"benchmark run failed for n={n_depts}: {proc.stderr[-2000:]}")


def run_benchmark(evidence_dir: Path, profile_counts=(1, 3, 5), jobs_per_dept: int = 24,
                  idle_seconds: float = 3.0) -> dict | None:
    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    pkg_root = Path(__file__).resolve().parent.parent
    profiles = pkg_root / "multisec_config" / "SECRETARY-PROFILES.json"
    results = []
    base = Path(__file__).resolve().parent.parent
    for n in profile_counts:
        state = evidence_dir / f".bench-state-{n}"
        try:
            out = _run_one(base, profiles, state, n, jobs_per_dept, idle_seconds)
        finally:
            import shutil
            shutil.rmtree(state, ignore_errors=True)
        out["measured_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        out["host"] = "sandbox (Linux)"
        results.append(out)
        print(f"n={n}: peak_rss={out['total']['peak_rss_mb']:.1f}MB cpu={out['total']['cpu_s']}s "
              f"done={out['drain']['jobs_done']} throughput={out['throughput_jobs_per_s']}j/s", flush=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    out_path = evidence_dir / f"multisec-resource-benchmark-{stamp}.json"
    out_path.write_text(json.dumps({"mission_id": "AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1",
                                    "jobs_per_dept": jobs_per_dept, "idle_seconds": idle_seconds,
                                    "runs": results}, indent=2), encoding="utf-8")
    print(f"evidence written: {out_path}", flush=True)
    return {"runs": results, "path": str(out_path)}
