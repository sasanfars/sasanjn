"""Channel adapters for existing bridges (wrap, never modify).

OpenCode Bridge P1
- Report 09 blocker: the installed queue has no automatic request_id
  allocation; `lab.py enqueue` requires a caller-supplied lowercase UUIDv4.
- The Secretary allocates the UUID idempotently (same idempotency key -> same
  UUID, persisted), then *proposes* the exact operator command. Execution of
  `lab.py enqueue` happens only with an approved, single-use approval and only
  when `opencode_p1.allow_operator_exec` is true. The bridge, its queue and its
  keys are untouched; the Secretary never reads the role keys.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path

from .security import audit_append
from .util import sha256_bytes, utc_now

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
P1_OPERATIONS = {"fixture.echo", "fixture.scan"}


class ChannelError(Exception):
    pass


class OpenCodeP1:
    def __init__(self, store, approvals, lab_dir: str | None, cfg: dict):
        self.store = store
        self.approvals = approvals
        self.dir = Path(lab_dir) if lab_dir else None
        self.allow_exec = bool(cfg.get("allow_operator_exec"))
        self.python = cfg.get("python") or "python"

    def available(self) -> bool:
        return bool(self.dir and (self.dir / "lab.py").is_file() and (self.dir / "uaf_queue.py").is_file())

    def allocate(self, idem_key: str, mission_id: str | None = None) -> dict:
        if not idem_key or len(idem_key) > 200:
            raise ChannelError("invalid idempotency key")
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM id_alloc WHERE idem_key=?", (idem_key,)).fetchone()
            if row:
                return {"request_id": row["request_id"], "idempotent": True}
            rid = str(uuid.uuid4())
            assert UUID4_RE.match(rid)
            db.execute("INSERT INTO id_alloc VALUES (?,?,?,?,?)", (idem_key, rid, "opencode-p1", mission_id, utc_now()))
            audit_append(db, "operator", "opencode.allocate", rid, {"idem": sha256_bytes(idem_key.encode())[:16]})
            return {"request_id": rid, "idempotent": False}

    def propose_enqueue(self, idem_key: str, operation: str, classification: str, actor: str,
                        mission_id: str | None = None, timeout_ms: int = 300_000) -> dict:
        if operation not in P1_OPERATIONS or classification not in ("L0", "L1"):
            raise ChannelError("operation/classification outside the P1 synthetic scope")
        if not (1_000 <= int(timeout_ms) <= 3_600_000):
            raise ChannelError("timeout out of range")
        rid = self.allocate(idem_key, mission_id)["request_id"]
        argv = ["lab.py", "enqueue", rid, operation, classification, "--timeout-ms", str(int(timeout_ms))]
        approval = self.approvals.request("opencode.enqueue", {"argv": argv, "mission_id": mission_id}, actor)
        return {"request_id": rid, "approval_id": approval, "operator_command": "python " + " ".join(argv),
                "note": "Run manually, or approve and let the Secretary execute it when operator exec is enabled."}

    def execute_approved(self, approval_id: int, timeout: int = 60) -> dict:
        if not (self.allow_exec and self.available()):
            raise ChannelError("operator execution disabled or lab not configured")
        ap = self.approvals.consume(approval_id, "opencode.enqueue")
        argv = ap["params"]["argv"]
        if argv[:2] != ["lab.py", "enqueue"] or not UUID4_RE.match(argv[2]) or argv[3] not in P1_OPERATIONS:
            raise ChannelError("approved command failed re-validation")
        return self._lab(argv[1:], timeout)

    def read(self, request_id: str) -> dict:
        if not UUID4_RE.match(request_id or ""):
            raise ChannelError("invalid request id")
        return self._lab(["read", request_id])

    def status(self) -> dict:
        if not self.available():
            return {"available": False}
        try:
            return {"available": True, **self._lab(["status"])}
        except ChannelError as exc:
            return {"available": True, "error": str(exc)}

    def _lab(self, args: list[str], timeout: int = 60) -> dict:
        if not self.available():
            raise ChannelError("OpenCode P1 lab not configured")
        proc = subprocess.run([self.python, "-B", "lab.py", *args], cwd=str(self.dir), capture_output=True,
                              timeout=timeout, shell=False)
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        try:
            data = json.loads(out.splitlines()[-1]) if out else {}
        except ValueError:
            raise ChannelError("unparseable lab output") from None
        if proc.returncode != 0:
            raise ChannelError(str(data.get("error", "lab error")))
        return data


def bridge_inventory(components: dict) -> list[dict]:
    """Static, read-only discovery of recovered bridges (files + hashes). No process is started."""
    from .util import hash_file
    out = []
    specs = [
        ("chatgpt-bridge-p0", components.get("chatgpt_bridge_dir"), ["server/aq_chatgpt_bridge.py", "mcp.json", "plugin.json"]),
        ("opencode-bridge-p1", components.get("opencode_p1_dir"), ["aq_mcp.py", "uaf_queue.py", "lab.py", "vendor/p0_factory.py"]),
        ("cherry-synthetic-executor", components.get("executor_dir"), ["aq_executor.py", "aq_bridge.py", "cherry-mcp.json"]),
        ("qa-adapter-v1", components.get("qa_adapter_dir"), ["qa_adapter.py", "qa-policy.json"]),
        ("agent-memory-v1.4", components.get("agent_memory_dir"), ["aq_memory_mcp.py", "aq_memory_search.py"]),
        ("model-router-v1.4", components.get("model_router_dir"), ["aq_router_mcp.py", "aq_router_budget.py", "aq_router_health.py"]),
    ]
    for name, d, files in specs:
        entry = {"component": name, "dir": d, "files": []}
        if d:
            for f in files:
                p = Path(d) / f
                entry["files"].append({"file": f, "present": p.is_file(), "sha256": hash_file(p)[0] if p.is_file() else None})
        entry["present"] = bool(entry["files"]) and all(x["present"] for x in entry["files"])
        out.append(entry)
    return out
