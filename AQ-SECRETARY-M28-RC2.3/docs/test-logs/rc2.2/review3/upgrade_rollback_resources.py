"""RC2.2 Review 3 - cross-version state compatibility + resource measurements (Arena engineering pass).

usage: python3 -B upgrade_rollback_resources.py <rc2.1-tree> <rc2.2-tree> <out-json>
Uses only the public CLI of each version on ONE shared state directory (no mocks):
RC2.1 init + stranded rows -> RC2.2 start (upgrade) -> RC2.1 start (rollback) -> RC2.2 again (idempotent).
"""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RC21, RC22, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
work = Path(tempfile.mkdtemp(prefix="aq-r3-"))
cfg = work / "secretary.json"
cfg.write_text(json.dumps({"state_dir": str(work / "state"),
                           "transfers": {"mock_remote_dir": str(work / "remote")}}), encoding="utf-8")
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
res = {"steps": []}


def cli(tree, *args, timeout=120):
    p = subprocess.run([sys.executable, "-B", "-m", "aqsec", "--config", str(cfg), *args], cwd=tree, env=env,
                       capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def db():
    c = sqlite3.connect(work / "state" / "secretary.sqlite3")
    c.row_factory = sqlite3.Row
    return c


def step(name, ok, **kw):
    res["steps"].append({"step": name, "ok": bool(ok), **kw})
    print(("PASS " if ok else "FAIL ") + name, json.dumps(kw, default=str)[:300])


# 1. RC2.1 creates state; simulate rows RC2.1 stranded in 'failed' (bare exception names)
rc, out, err = cli(RC21, "init")
step("rc2.1 init", rc == 0, version=cli(RC21, "version")[1].strip())
c = db()
with c:
    for e in ("OperationalError", "OSError", "ValueError"):
        c.execute("INSERT INTO memory_outbox (op, args, state, error, at) VALUES ('update_mission', ?, 'failed', ?, 'x')",
                  (json.dumps({"mission_id": "AQ-M28-R3", "status": "IN_PROGRESS"}), e))
c.close()


def schema_version():
    c = db()
    try:
        return c.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0]
    finally:
        c.close()


res["schema_version_rc2.1"] = schema_version()

# 2. upgrade: RC2.2 on the same state
rc, out, err = cli(RC22, "init")
rep = json.loads(out)["recovery"].get("memory_outbox_stranded") if rc == 0 else None
c = db()
states = [dict(r) for r in c.execute("SELECT state, error FROM memory_outbox ORDER BY id")]
has_retry = bool(c.execute("SELECT name FROM sqlite_master WHERE name='memory_outbox_retry'").fetchone())
ev = c.execute("SELECT COUNT(*) FROM recovery_events WHERE kind='memory-outbox-stranded'").fetchone()[0]
c.close()
res["schema_version_after_rc2.2"] = schema_version()
step("schema_version unchanged by rc2.2 (rollback-safe)", res["schema_version_after_rc2.2"] == res["schema_version_rc2.1"],
     before=res["schema_version_rc2.1"], after=res["schema_version_after_rc2.2"])
step("rc2.2 upgrade start", rc == 0 and rep and len(rep["requeued"]) == 2 and len(rep["relabelled_permanent"]) == 1
     and has_retry and ev == 1, report=rep, outbox=states, retry_table=has_retry, err=err[-300:])
rc, out, err = cli(RC22, "keys", "check")
step("rc2.2 keys check", rc == 0 and json.loads(out)["ok"], rc=rc)
rc, out, err = cli(RC22, "verify-audit")
step("rc2.2 verify-audit", rc == 0 and json.loads(out).get("ok", True), out=out[:200])

# 3. rollback: RC2.1 on the RC2.2-touched state (extra table must be ignored)
for cmd in ("init", "health", "verify-audit", "tick"):
    rc, out, err = cli(RC21, cmd)
    step(f"rollback rc2.1 {cmd}", rc == 0, err=err[-300:])

# 4. re-upgrade is idempotent (no second stranded recovery)
rc, out, err = cli(RC22, "init")
rep2 = json.loads(out)["recovery"].get("memory_outbox_stranded") if rc == 0 else None
c = db()
ev2 = c.execute("SELECT COUNT(*) FROM recovery_events WHERE kind='memory-outbox-stranded'").fetchone()[0]
c.close()
step("rc2.2 re-upgrade idempotent", rc == 0 and ev2 == 1 and rep2 == {"requeued": [], "relabelled_permanent": []},
     report=rep2)


# 5. resources: idle RSS of serve (each version, own state), 20 s after start
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def rss_kb(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return None


res["resources"] = {}
for label, tree in (("rc2.1", RC21), ("rc2.2", RC22)):
    w = Path(tempfile.mkdtemp(prefix=f"aq-r3-rss-{label}-"))
    cf = w / "secretary.json"
    port = free_port()
    cf.write_text(json.dumps({"state_dir": str(w / "state"), "server": {"port": port},
                              "transfers": {"mock_remote_dir": str(w / "remote")}}), encoding="utf-8")
    subprocess.run([sys.executable, "-B", "-m", "aqsec", "--config", str(cf), "init"], cwd=tree, env=env,
                   capture_output=True, timeout=60)
    p = subprocess.Popen([sys.executable, "-B", "-m", "aqsec", "--config", str(cf), "serve"], cwd=tree, env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    samples = []
    for _ in range(4):
        time.sleep(5)
        samples.append(rss_kb(p.pid))
    p.terminate()
    p.wait(20)
    res["resources"][label] = {"idle_rss_kb_samples_5s": samples, "idle_rss_mb_last": round(samples[-1] / 1024, 1)}
    print(label, res["resources"][label])

# 6. replay cost: 5,000 pending rows, Agent-Memory unavailable then a fake available component
sys.path.insert(0, str(RC22))
sys.path.insert(0, str(RC22 / "tests"))
from aqsec.app import Secretary  # noqa: E402
from aqsec.config import load  # noqa: E402

w = Path(tempfile.mkdtemp(prefix="aq-r3-replay-"))
sec = Secretary(load(None, {"state_dir": str(w / "state"), "transfers": {"mock_remote_dir": str(w / "r")}}, root=RC22))
with sec.store.tx() as d:
    for i in range(5000):
        d.execute("INSERT INTO memory_outbox (op, args, state, at) VALUES ('update_mission', ?, 'pending', 'x')",
                  (json.dumps({"mission_id": f"AQ-M28-P{i}", "status": "IN_PROGRESS"}),))


class Locked:
    def update_mission(self, **k):
        raise sqlite3.OperationalError("database is locked")


class Ok:
    def update_mission(self, **k):
        return {"status": "OK"}


sec.memory.mod = Locked()
t0 = time.perf_counter()
r1 = sec.memory.replay_outbox()
t1 = time.perf_counter()
due_t0 = time.perf_counter()
due = sec.memory.due()
due_t1 = time.perf_counter()
sec.memory.mod = Ok()
r2 = sec.memory.replay_outbox()
t2 = time.perf_counter()
sec.shutdown()
res["replay_5000"] = {"all_transient_seconds": round(t1 - t0, 3), "retry_counts": r1,
                      "due_check_seconds_after_backoff": round(due_t1 - due_t0, 4), "due_while_backing_off": due,
                      "recovery_seconds": round(t2 - t1, 3), "recovered": r2.get("replayed")}
print("replay_5000", res["replay_5000"])
res["all_steps_ok"] = all(s["ok"] for s in res["steps"])
OUT.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
print("ALL STEPS OK" if res["all_steps_ok"] else "SOME STEPS FAILED")
