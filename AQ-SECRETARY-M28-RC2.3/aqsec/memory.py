"""Module D: Persistent Memory — adapter over the existing AQ-Agent-Memory V1.4.

The Agent-Memory source and schema are NOT modified. Its module
`aq_memory_mcp.py` imports FastMCP at import time; when the `mcp` package is
absent, a minimal no-op shim is registered so the existing tool functions can
be called in-process. With `mcp` installed (the Windows Agent-Memory venv
has mcp 1.30.0) the real package is used and nothing is shimmed.

Verified vs. unverified separation
- Claims made by agents/models: category "CLAIM" (Agent-Memory keeps its own
  verification_status = UNVERIFIED).
- Evidence the Secretary verified itself (SHA-256 computed locally, seal and
  manifest checked): category "EVIDENCE-VERIFIED" plus an asset/version record
  with the computed hash. Model output can never be written as EVIDENCE.

If Agent-Memory is not configured or unavailable, writes go to a durable
`memory_outbox` and are replayed when it becomes available (restart-safe).

RC2.2 (OC-RC2-001): replay state machine
    pending --success--> done
    pending --component CONFLICT--> conflict                     (terminal, never overwritten)
    pending --permanent error (bad args / unknown op)--> failed   (terminal dead letter, "permanent:<Cls>",
                                                                   visible + operator requeue)
    pending --transient error (locked DB, OSError, timeout, ...)--> pending   (attempts+1, capped backoff
                                                                   persisted in memory_outbox_retry)
    failed  --operator requeue--> pending
RC2/RC2.1 turned EVERY replay exception into terminal 'failed' and replay only selected
'pending', so one temporary outage stranded the operation forever (and replay only ran at
start-up). Transient failures are now never terminal; replay also runs from tick(); rows that
RC2/RC2.1 stranded are requeued once at start-up. Duplicate writes are prevented by the
component's own idempotency (verified in Agent-Memory V1.4: save_memory / register_asset /
register_mission / register_asset_version return ALREADY_EXISTS; update_mission is an UPDATE ... SET,
so a re-apply after a crash changes no data and only adds an Agent-Memory audit row) plus a
per-process single-flight replay lock. Delivery is at-least-once, effect is idempotent.
"""

from __future__ import annotations

import importlib
import json
import sqlite3
import sys
import threading
import time
import types
from pathlib import Path

from .util import utc_now

STATE_MAP = {  # Secretary lifecycle -> Agent-Memory V1.4 mission statuses
    "created": "PENDING", "authorized": "PENDING", "assigned": "IN_PROGRESS", "running": "IN_PROGRESS",
    "waiting-human": "HOLD", "temporarily-unobservable": "HOLD", "failed": "BLOCKED",
    "completed": "REPORTED_COMPLETE", "evidence-received": "REPORTED_COMPLETE", "independently-accepted": "REPORTED_COMPLETE",
}
_IMPORT_LOCK = threading.Lock()


def mirror_evidence(m: dict) -> str:
    """Evidence summary mirrored with a mission (m: Missions.get() row, evidence already parsed)."""
    return json.dumps({"secretary_state": m["state"], "accepted_by": m["accepted_by"],
                       "evidence_sha256": [e["sha256"] for e in m["evidence"]][:20]})


MIRROR_CONVERGE_ROUNDS = 5  # re-apply rounds while concurrent transitions keep changing the mission

# Errors that will deterministically recur for the same stored arguments -> dead letter.
# Everything else (sqlite3.OperationalError "database is locked"/"unable to open", OSError,
# TimeoutError, unknown runtime errors) is treated as transient: retried, never terminal.
PERMANENT_ERRORS = (ValueError, TypeError, KeyError, AttributeError, sqlite3.IntegrityError)
PERMANENT_NAMES = {"ValueError", "TypeError", "KeyError", "AttributeError", "IntegrityError", "JSONDecodeError",
                   "UnicodeDecodeError", "UnicodeEncodeError"}
RETRY_BASE_SECONDS = 5.0
RETRY_CAP_SECONDS = 900.0
STUCK_ATTEMPTS = 10  # owner notification threshold (once per row); retries continue


def is_permanent(exc: BaseException) -> bool:
    return isinstance(exc, PERMANENT_ERRORS)


def retry_delay(attempts: int, base: float = RETRY_BASE_SECONDS, cap: float = RETRY_CAP_SECONDS) -> float:
    # exponent clamped: attempts grows without bound (retries never become terminal), and
    # 2**n for large n cannot be converted to float (found by the RC2.2 adversarial pass)
    return min(cap, base * (2 ** min(max(0, attempts - 1), 30)))


def _install_fastmcp_shim():
    if "mcp.server.fastmcp" in sys.modules:
        return False
    try:
        importlib.import_module("mcp.server.fastmcp")
        return False
    except Exception:
        pass

    class FastMCP:  # minimal stand-in: decorators return the original function
        def __init__(self, *a, **k):
            self.name = a[0] if a else "shim"

        def tool(self, *a, **k):
            return lambda fn: fn

        def run(self, *a, **k):
            raise RuntimeError("FastMCP shim cannot serve; install mcp to run the MCP server")

    mcp_pkg = types.ModuleType("mcp")
    server = types.ModuleType("mcp.server")
    fast = types.ModuleType("mcp.server.fastmcp")
    fast.FastMCP = FastMCP
    mcp_pkg.server = server
    server.fastmcp = fast
    sys.modules.setdefault("mcp", mcp_pkg)
    sys.modules.setdefault("mcp.server", server)
    sys.modules["mcp.server.fastmcp"] = fast
    return True


class AgentMemory:
    def __init__(self, store, directory: str | Path | None, notify=None, clock=time.time):
        self.store = store
        self.dir = Path(directory) if directory else None
        self.mod = None
        self.search_mod = None
        self.classifier_mod = None
        self.shimmed = False
        self.error = None
        self.notify = notify or (lambda *a, **k: None)
        self.clock = clock
        self._replay_lock = threading.Lock()
        # Review 3 (R3-F1): component-level gate. A transient failure means the COMPONENT is unavailable
        # (Agent-Memory waits up to 10 s per call on a locked DB); tick-driven replays back off as a whole
        # instead of hitting every pending row while holding the Secretary lock. In memory only:
        # start-up replay is forced anyway.
        self._gate_until = 0.0
        self._gate_failures = 0
        # RC2.3 (D1): every mission-mirror EFFECT (live or replay) runs under this lock, so within one process a
        # mirror can never interleave with another mirror of a different version.
        self._mirror_lock = threading.Lock()
        self._load()

    def _load(self):
        if not self.dir:
            self.error = "agent_memory_dir not configured"
            return
        if not (self.dir / "aq_memory_mcp.py").is_file() or not (self.dir / "aq_agent_memory.sqlite3").is_file():
            self.error = "Agent-Memory files not found"
            return
        with _IMPORT_LOCK:
            try:
                self.shimmed = _install_fastmcp_shim()
                sys.path.insert(0, str(self.dir))
                try:
                    for name in ("aq_memory_mcp", "aq_memory_search", "aq_asset_classifier"):
                        sys.modules.pop(name, None)
                    self.mod = importlib.import_module("aq_memory_mcp")
                    self.search_mod = importlib.import_module("aq_memory_search")
                    self.classifier_mod = importlib.import_module("aq_asset_classifier")
                finally:
                    sys.path.remove(str(self.dir))
                # Pin the module DB to the configured directory (the module already does; assert it).
                if Path(self.mod.DB).resolve() != (self.dir / "aq_agent_memory.sqlite3").resolve():
                    raise RuntimeError("Agent-Memory DB path mismatch")
                self.error = None
            except Exception as exc:
                self.mod = None
                self.error = f"import failed: {exc.__class__.__name__}"

    @property
    def available(self) -> bool:
        return self.mod is not None

    def status(self) -> dict:
        out = {"available": self.available, "dir": str(self.dir) if self.dir else None, "error": self.error,
               "fastmcp_shim": self.shimmed,
               "outbox_pending": self.store.one("SELECT COUNT(*) n FROM memory_outbox WHERE state='pending'")["n"],
               "outbox_failed": self.store.one("SELECT COUNT(*) n FROM memory_outbox WHERE state='failed'")["n"],
               "outbox_conflict": self.store.one("SELECT COUNT(*) n FROM memory_outbox WHERE state='conflict'")["n"],
               "outbox_retrying": self.store.one("SELECT COUNT(*) n FROM memory_outbox o JOIN memory_outbox_retry r"
                                                 " ON r.outbox_id=o.id WHERE o.state='pending'")["n"]}
        if self.available:
            try:
                out["statistics"] = self.mod.memory_statistics()
            except Exception as exc:
                out["statistics_error"] = exc.__class__.__name__
        return out

    def classifier(self):
        if self.classifier_mod:
            return lambda name: self.classifier_mod.classify_asset(name)
        return None

    # -- writes (with durable outbox) ---------------------------------------
    def _enqueue(self, op: str, args: dict, error: str | None = None, state: str = "pending") -> dict:
        args = dict(args)
        version = args.pop("version", None) if op == self.MIRROR_OP else None  # RC2.3: kept RC2.2-compatible
        with self.store.tx() as db:
            cur = db.execute("INSERT INTO memory_outbox (op, args, state, error, at) VALUES (?,?,?,?,?)",
                             (op, json.dumps(args), state, error, utc_now()))
            if version is not None:
                db.execute("INSERT INTO memory_outbox_mirror_version (outbox_id, version) VALUES (?,?)",
                           (cur.lastrowid, int(version)))
        if state == "failed":
            self.notify("error", f"Agent-Memory rejected {op} ({error}); kept as dead letter, operator can requeue",
                        None)
            return {"status": "REJECTED_DEAD_LETTER", "error": error}
        return {"status": "QUEUED_OUTBOX"} | ({"error": error} if error else {})

    def _enqueue_failure(self, op: str, args: dict, exc: Exception) -> dict:
        """RC2.2: a permanent error (invalid arguments) is not retried forever; it is kept as a
        visible dead letter. Every other connected failure is queued for replay (RC2.1 W-07)."""
        if is_permanent(exc):
            return self._enqueue(op, args, "permanent:" + exc.__class__.__name__, state="failed")
        return self._enqueue(op, args, "connected-failure:" + exc.__class__.__name__)

    def _call(self, op: str, **args):
        """RC2.1 (OPENCODE-RC1-007 / W-MAJOR-07): a failure of the CONNECTED component is now
        queued durably as well (RC1/RC2 only queued while disconnected; the caller swallowed
        the exception and the operation was lost)."""
        if not self.available:
            return self._enqueue(op, args)
        try:
            return getattr(self.mod, op)(**args)
        except Exception as exc:
            return self._enqueue_failure(op, args, exc)

    def record_claim(self, title: str, content: str, source: str) -> dict:
        return self._call("save_memory", category="CLAIM", title=title[:300], content=content[:10000], source=source[:1000])

    def record_decision(self, title: str, content: str, source: str) -> dict:
        return self._call("save_memory", category="DECISION", title=title[:300], content=content[:10000], source=source[:1000])

    def record_verified_evidence(self, name: str, location: str, sha256: str, method: str, mission_id: str | None) -> dict:
        if not (isinstance(sha256, str) and len(sha256) == 64):
            raise ValueError("verified evidence requires a locally computed SHA-256")
        asset = self._call("register_asset", name=name[:300], asset_type="EVIDENCE", location=location[:2000], sha256=sha256)
        mem = self._call("save_memory", category="EVIDENCE-VERIFIED", title=name[:300],
                         content=json.dumps({"sha256": sha256, "method": method, "mission": mission_id,
                                             "verified_by": "AQ-Secretary-M28"}),
                         source=location[:1000])
        return {"asset": asset, "memory": mem}

    MIRROR_OP = "secretary.mirror_mission"

    def mirror_mission(self, mission_id: str, title: str, agent: str, state: str, evidence: str = "",
                       version: int | None = None) -> dict:
        """Mirror status into Agent-Memory (authoritative). Never rewrites AM title/agent.

        RC2.1: whenever the mirror cannot be completed (disconnected OR connected failure) one
        durable outbox row with op 'secretary.mirror_mission' is written. Replay re-runs this
        method against the live component, so the conflict check (different mission under the
        same id -> CONFLICT, untouched) also protects replays; nothing is blindly overwritten."""
        args = {"mission_id": mission_id, "title": title[:300], "agent": (agent or "")[:150], "state": state,
                "evidence": evidence[:5000]}
        if version is not None:
            args["version"] = int(version)
        if not self.available:
            return self._enqueue(self.MIRROR_OP, args)
        try:
            return self._mirror_ordered(args)
        except Exception as exc:
            return self._enqueue_failure(self.MIRROR_OP, args, exc)

    # -- RC2.3 (D1 / OC-RC2-001): ordered, convergent mission mirroring -------------------------------------
    # Root cause: a queued snapshot (e.g. created/PENDING, written while Agent-Memory was locked) was replayed at
    # the next start-up AFTER newer transitions had already been mirrored live, and _mirror_live blindly wrote the
    # snapshot's state: IN_PROGRESS -> PENDING. Invariant: Agent-Memory must never be moved to a mission state
    # older than one it already holds from this Secretary.
    # Fix (ordering key = missions.version, the optimistic-concurrency column incremented by every transition):
    #   * a snapshot is never applied as such; the effect always writes the Secretary's CURRENT mission state
    #     (state-based, idempotent, convergent: duplicates, delays and out-of-order delivery all end in the newest
    #     state; no state ranking);
    #   * memory_mirror_hw records the highest version CONFIRMED in Agent-Memory (after the call returned);
    #     a queued snapshot whose version is below it is superseded and skipped without touching Agent-Memory;
    #   * after writing, the mission version is re-read; if a concurrent transition (other thread or process)
    #     committed meanwhile, the current state is re-applied (bounded rounds), so the last writer wins with the
    #     newest version even across processes. Legitimate later transitions always carry a higher version.
    def _current_mission(self, mission_id: str) -> dict | None:
        row = self.store.one("SELECT mission_id, title, assignee, state, version, evidence, accepted_by FROM missions"
                             " WHERE mission_id=?", (mission_id,))
        if not row:
            return None
        try:
            row["evidence"] = json.loads(row["evidence"] or "[]")
        except ValueError:
            row["evidence"] = []
        return row

    def _hw(self, mission_id: str) -> int | None:
        row = self.store.one("SELECT version FROM memory_mirror_hw WHERE mission_id=?", (mission_id,))
        return int(row["version"]) if row else None

    def _set_hw(self, mission_id: str, version: int, state: str) -> None:
        with self.store.tx() as db:  # monotonic: never lowers the confirmed version
            db.execute("INSERT INTO memory_mirror_hw (mission_id, version, state, updated_at) VALUES (?,?,?,?)"
                       " ON CONFLICT(mission_id) DO UPDATE SET version=excluded.version, state=excluded.state,"
                       " updated_at=excluded.updated_at WHERE excluded.version > memory_mirror_hw.version",
                       (mission_id, int(version), state, utc_now()))

    def _mirror_ordered(self, args: dict) -> dict:
        mission_id = args["mission_id"]
        snap_v = args.get("version")
        with self._mirror_lock:
            hw = self._hw(mission_id)
            if snap_v is not None and hw is not None and int(snap_v) <= hw:
                return {"status": "SUPERSEDED", "snapshot_version": int(snap_v), "confirmed_version": hw}
            res, applied = None, None
            for _ in range(MIRROR_CONVERGE_ROUNDS):
                cur = self._current_mission(mission_id)
                if cur is None:  # mission unknown to this Secretary (pre-RC2.3 / foreign row): apply as stored
                    payload = {k: args[k] for k in ("mission_id", "title", "agent", "state", "evidence")}
                    return self._mirror_live(**payload)
                if hw is not None and cur["version"] <= hw:
                    return {"status": "SUPERSEDED", "snapshot_version": snap_v, "confirmed_version": hw}
                res = self._mirror_live(mission_id, cur["title"], (cur["assignee"] or "")[:150], cur["state"],
                                        mirror_evidence(cur)[:5000])
                if isinstance(res, dict) and res.get("status") == "CONFLICT":
                    return res
                applied = cur
                self._set_hw(mission_id, cur["version"], cur["state"])
                hw = max(hw or 0, cur["version"])
                again = self._current_mission(mission_id)
                if again is None or again["version"] == cur["version"]:
                    break
            else:
                raise TimeoutError("mission kept changing while mirroring; retried later")
            if isinstance(res, dict) and applied is not None:
                res = dict(res, mirrored_version=applied["version"], mirrored_state=applied["state"])
                if snap_v is not None and int(snap_v) < applied["version"]:
                    res["superseded_snapshot"] = int(snap_v)
            return res

    def _mirror_live(self, mission_id: str, title: str, agent: str, state: str, evidence: str) -> dict:
        reg = None
        existing = self.mod.get_mission(mission_id)
        if existing.get("status") == "NOT_FOUND":
            reg = self.mod.register_mission(mission_id=mission_id, title=title, agent=agent)
        elif existing.get("title") != title:
            return {"status": "CONFLICT", "note": "Agent-Memory holds a different mission under this id; not touched"}
        upd = self.mod.update_mission(mission_id=mission_id, status=STATE_MAP[state], evidence=evidence)
        return {"register": reg, "update": upd}

    def get_mission(self, mission_id: str) -> dict:
        if not self.available:
            return {"status": "UNAVAILABLE"}
        return self.mod.get_mission(mission_id)

    def search(self, query: str, limit: int = 10) -> list:
        if not self.available:
            return []
        try:
            return self.search_mod.smart_search(query, limit=limit)
        except Exception:
            return self.mod.search_memory(query, limit=limit)

    # -- durable outbox replay (RC2.2, OC-RC2-001) -----------------------------------------
    def _apply(self, row: dict):
        args = json.loads(row["args"])
        if row["op"] == self.MIRROR_OP:
            if "version" not in args and row.get("id") is not None:
                v = self.store.one("SELECT version FROM memory_outbox_mirror_version WHERE outbox_id=?", (row["id"],))
                if v:
                    args["version"] = v["version"]
            return self._mirror_ordered(args)  # RC2.3 (D1): never replays a snapshot blindly
        # RC1/RC2 rows (direct Agent-Memory function names) replay as before; only public
        # Agent-Memory tool functions are callable (no dunder / private attribute access).
        if row["op"].startswith("_") or not callable(getattr(self.mod, row["op"], None)):
            raise AttributeError("unknown outbox operation")
        return getattr(self.mod, row["op"])(**args)

    def _gated(self, now: float) -> bool:
        return now < self._gate_until <= now + RETRY_CAP_SECONDS  # beyond the cap = clock stepped back

    def replay_outbox(self, force: bool = True, limit: int | None = None, deadline: float | None = None,
                      stop=None, group_commit: int = 1) -> dict:
        """Replay pending rows. force=True (start-up / explicit) ignores the backoff schedule;
        tick() calls force=False (respecting row backoff and the component gate) with limit=200.
        A pass stops at the first transient failure: the component is unavailable, so the other rows
        stay pending without spending attempts (bounded Secretary-lock hold time, Review 3 R3-F1).
        Never raises: an unavailable Secretary DB defers the remaining rows (they stay pending).

        RC2.3 (performance B/C):
        - deadline (time.monotonic() value) / stop (callable -> bool, e.g. shutdown or emergency stop): the pass
          ends between two rows; the rest stays pending untouched ("deferred_budget"/"stopped").
        - group_commit=k: 'done'/'conflict' outcomes are recorded in one Secretary transaction per k rows (each
          still only AFTER its Agent-Memory call returned: no early acknowledgement). A crash re-applies at most
          the k unrecorded rows, in their original order, through the component's idempotency (the same
          at-least-once/idempotent-effect contract as RC2.2, whose window was 1 row). 'retry'/'failed' outcomes
          and every pass end flush immediately. Durability settings are unchanged (synchronous=FULL)."""
        if not self.available:
            return {"replayed": 0, "available": False}
        if not self._replay_lock.acquire(blocking=False):
            return {"replayed": 0, "available": True, "busy": True}  # single-flight: no concurrent replay
        out = {"replayed": 0, "failed": 0, "conflicts": 0, "retry": 0, "deferred": 0, "skipped_backoff": 0,
               "deferred_after_transient": 0, "available": True}
        batch: list[tuple[dict, str, str | None]] = []
        group_commit = max(1, int(group_commit or 1))
        try:
            now = self.clock()
            if not force and self._gated(now):
                out["gated"] = True
                return out
            try:
                rows = self.store.query(
                    "SELECT o.id, o.op, o.args, o.state, r.attempts AS r_attempts, r.next_epoch AS r_next"
                    " FROM memory_outbox o LEFT JOIN memory_outbox_retry r ON r.outbox_id=o.id"
                    " WHERE o.state='pending' ORDER BY o.id")
            except Exception as exc:
                out["deferred"] = -1
                out["error"] = "secretary-db:" + exc.__class__.__name__
                return out
            attempted = 0
            for idx, row in enumerate(rows):
                if (deadline is not None and time.monotonic() >= deadline) or (stop is not None and stop()):
                    out["stopped" if stop is not None and stop() else "deferred_budget"] = len(rows) - idx
                    break
                # a schedule further away than the cap is impossible -> the wall clock stepped back
                # (Review 2, R2-F4); treat it as due instead of starving the row for the skew
                if not force and row["r_next"] is not None and now < row["r_next"] <= now + RETRY_CAP_SECONDS:
                    out["skipped_backoff"] += 1
                    continue
                if limit is not None and attempted >= limit:  # bounded work per tick (R3-F1)
                    out["deferred"] += 1
                    continue
                attempted += 1
                try:
                    res = self._apply(row)
                    if isinstance(res, dict) and res.get("status") == "CONFLICT":
                        state, err = "conflict", "agent-memory holds a different mission under this id"
                    elif isinstance(res, dict) and res.get("status") == "SUPERSEDED":
                        # RC2.3 (D1): a newer version is already confirmed in Agent-Memory; nothing applied
                        sv = res.get("snapshot_version")
                        state, err = "done", (f"superseded:{'v' + str(sv) if sv is not None else 'unversioned'}"
                                              f"<=v{res.get('confirmed_version')}")
                        out["superseded"] = out.get("superseded", 0) + 1
                    else:
                        state, err = "done", None
                except Exception as exc:
                    state = "failed" if is_permanent(exc) else "retry"
                    err = ("permanent:" if state == "failed" else "transient:") + exc.__class__.__name__
                try:
                    if state in ("done", "conflict") and group_commit > 1:
                        batch.append((row, state, err))
                        if len(batch) >= group_commit:
                            self._record_batch(batch)
                            batch = []
                    else:
                        if batch:
                            self._record_batch(batch)
                            batch = []
                        # backoff counts from the FAILURE time (an Agent-Memory call can itself wait ~10 s)
                        self._record(row, state, err, self.clock() if state == "retry" else now)
                except Exception as exc:  # own DB unavailable: rows stay pending, replay is idempotent
                    counted = [x for x in batch if x[0] is not row]  # earlier rows were already counted
                    out["deferred"] += len(counted) + 1
                    out["replayed"] -= sum(1 for x in counted if x[1] == "done")
                    out["conflicts"] -= sum(1 for x in counted if x[1] == "conflict")
                    batch = []
                    out["error"] = "secretary-db:" + exc.__class__.__name__
                    break
                out[{"done": "replayed", "conflict": "conflicts", "failed": "failed", "retry": "retry"}[state]] += 1
                if state == "retry":  # component unavailable: stop this pass, keep the rest pending untouched
                    self._gate_failures += 1
                    self._gate_until = self.clock() + retry_delay(self._gate_failures)
                    out["deferred_after_transient"] = len(rows) - idx - 1
                    break
                self._gate_failures, self._gate_until = 0, 0.0
            if batch:
                try:
                    self._record_batch(batch)
                except Exception as exc:  # unrecorded rows stay pending (idempotent re-apply later)
                    out["deferred"] += len(batch)
                    out["replayed"] -= sum(1 for b in batch if b[1] == "done")
                    out["conflicts"] -= sum(1 for b in batch if b[1] == "conflict")
                    out["error"] = "secretary-db:" + exc.__class__.__name__
                batch = []
            return out
        finally:
            self._replay_lock.release()

    def _record_batch(self, batch) -> None:
        """RC2.3: terminal success outcomes ('done'/'conflict') of several rows in ONE transaction."""
        with self.store.tx() as db:
            for row, state, err in batch:
                cur = db.execute("UPDATE memory_outbox SET state=?, error=? WHERE id=? AND state='pending'",
                                 (state, err, row["id"]))
                if cur.rowcount == 1 and row.get("r_attempts") is not None:
                    db.execute("DELETE FROM memory_outbox_retry WHERE outbox_id=?", (row["id"],))

    def pending_count(self) -> int:
        return self.store.one("SELECT COUNT(*) n FROM memory_outbox WHERE state='pending'")["n"]

    def _record(self, row: dict, state: str, err: str | None, now: float) -> None:
        notify_stuck = notify_dead = False
        with self.store.tx() as db:
            if state == "retry":
                attempts = int(row["r_attempts"] or 0) + 1
                db.execute("INSERT INTO memory_outbox_retry (outbox_id, attempts, next_epoch, last_error, updated_at)"
                           " VALUES (?,?,?,?,?) ON CONFLICT(outbox_id) DO UPDATE SET attempts=excluded.attempts,"
                           " next_epoch=excluded.next_epoch, last_error=excluded.last_error,"
                           " updated_at=excluded.updated_at",
                           (row["id"], attempts, now + retry_delay(attempts), err, utc_now()))
                # stays 'pending': a transient failure is never terminal
                db.execute("UPDATE memory_outbox SET error=? WHERE id=? AND state='pending'",
                           (f"{err} (attempt {attempts})", row["id"]))
                notify_stuck = attempts == STUCK_ATTEMPTS
            else:
                cur = db.execute("UPDATE memory_outbox SET state=?, error=? WHERE id=? AND state='pending'",
                                 (state, err, row["id"]))
                if cur.rowcount == 1:
                    db.execute("DELETE FROM memory_outbox_retry WHERE outbox_id=?", (row["id"],))
                notify_dead = state == "failed" and cur.rowcount == 1
        if notify_stuck:
            self.notify("error", f"Agent-Memory replay of outbox row {row['id']} ({row['op']}) still failing after"
                                 f" {STUCK_ATTEMPTS} attempts ({err}); retries continue", None)
        if notify_dead:
            self.notify("error", f"Agent-Memory outbox row {row['id']} ({row['op']}) rejected ({err}); dead letter,"
                                 " operator can requeue", None)

    def recover_stranded(self) -> dict:
        """One-time upgrade recovery: RC2/RC2.1 wrote 'failed' with a bare exception class name for
        EVERY replay error (OC-RC2-001). Transient ones are returned to 'pending'; deterministic
        ones are relabelled 'permanent:<Cls>' and stay visible. RC2.2's own dead letters already
        carry the 'permanent:' prefix and are never touched here (idempotent)."""
        requeued, relabelled = [], []
        with self.store.tx() as db:
            for r in db.execute("SELECT id, error FROM memory_outbox WHERE state='failed'"
                                " AND (error IS NULL OR error NOT LIKE 'permanent:%')").fetchall():
                name = (r["error"] or "").split(":")[-1].strip()
                if name in PERMANENT_NAMES:
                    db.execute("UPDATE memory_outbox SET error=? WHERE id=?", ("permanent:" + name, r["id"]))
                    relabelled.append(r["id"])
                else:
                    db.execute("UPDATE memory_outbox SET state='pending', error=? WHERE id=?",
                               (f"requeued-rc2.2:{r['error'] or 'unknown'}", r["id"]))
                    requeued.append(r["id"])
            if requeued or relabelled:
                db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at)"
                           " VALUES (?,?,?,?,?,?)", ("restart", "memory-outbox-stranded",
                                                      json.dumps({"requeued": requeued, "relabelled": relabelled}),
                                                      "requeue-transient", "ok", utc_now()))
        return {"requeued": requeued, "relabelled_permanent": relabelled}

    def requeue(self, actor: str, ids: list | None = None) -> dict:
        """Operator action: return dead-letter rows to 'pending' (all failed rows if ids is None)."""
        from .security import audit_append
        with self.store.tx() as db:
            if ids is None:
                rows = db.execute("SELECT id FROM memory_outbox WHERE state='failed'").fetchall()
                ids = [r["id"] for r in rows]
            ids = [int(i) for i in ids][:1000]
            done = []
            for i in ids:
                cur = db.execute("UPDATE memory_outbox SET state='pending', error=? WHERE id=? AND state='failed'",
                                 (f"requeued-by:{actor}", i))
                if cur.rowcount:
                    db.execute("DELETE FROM memory_outbox_retry WHERE outbox_id=?", (i,))
                    done.append(i)
            audit_append(db, actor, "memory.outbox.requeue", str(len(done)), {"ids": done})
        return {"requeued": done}

    def outbox(self, limit: int = 200) -> list:
        """Operator view without stored arguments (content stays in the DB)."""
        return self.store.query(
            "SELECT o.id, o.op, o.state, o.error, o.at, r.attempts, r.next_epoch FROM memory_outbox o"
            " LEFT JOIN memory_outbox_retry r ON r.outbox_id=o.id ORDER BY o.id DESC LIMIT ?", (int(limit),))

    def due(self) -> bool:
        """Cheap check used by tick(): is there a pending row whose backoff has elapsed?"""
        if not self.available:
            return False
        now = self.clock()
        if self._gated(now):
            return False
        row = self.store.one("SELECT COUNT(*) n FROM memory_outbox o LEFT JOIN memory_outbox_retry r"
                             " ON r.outbox_id=o.id WHERE o.state='pending' AND (r.next_epoch IS NULL"
                             " OR r.next_epoch<=? OR r.next_epoch>?)", (now, now + RETRY_CAP_SECONDS))
        return bool(row and row["n"])
