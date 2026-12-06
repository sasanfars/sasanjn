"""Secretary operational state (SQLite, WAL, synchronous=FULL).

This database holds the Secretary's *operational projection*: registry,
tracking states, archive index, transfer queue, approvals, notifications and
audit. It is NOT an authoritative mission ledger: the Hub and Agent-Memory
remain authoritative. Divergences are reported, never silently resolved.
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 2

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)""",
    """CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY, display TEXT NOT NULL, kind TEXT, channels TEXT NOT NULL,
        tools TEXT NOT NULL, capabilities TEXT NOT NULL, limits TEXT NOT NULL,
        permissions_profile TEXT NOT NULL, status TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
        status_evidence TEXT, notes TEXT, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS agent_status_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, old TEXT, new TEXT NOT NULL,
        verified INTEGER NOT NULL, evidence_sha256 TEXT, evidence_ref TEXT, actor TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS missions (
        mission_id TEXT PRIMARY KEY, title TEXT NOT NULL, project TEXT, assignee TEXT, reviewer TEXT,
        state TEXT NOT NULL, authority TEXT NOT NULL DEFAULT 'hub', hub_ref TEXT, created_by TEXT NOT NULL,
        completion_claim TEXT, evidence TEXT, accepted_by TEXT, last_seen_at REAL, version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS mission_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT NOT NULL, from_state TEXT, to_state TEXT NOT NULL,
        actor TEXT NOT NULL, reason TEXT, evidence_sha256 TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS inbox_watch (
        path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime REAL NOT NULL, stable_count INTEGER NOT NULL DEFAULT 0,
        processed INTEGER NOT NULL DEFAULT 0, processed_sha256 TEXT)""",
    """CREATE TABLE IF NOT EXISTS archive_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, source_path TEXT NOT NULL, sha256 TEXT NOT NULL,
        md5 TEXT NOT NULL, size INTEGER NOT NULL, mission_id TEXT, project TEXT, classification TEXT,
        version_key TEXT, version INTEGER, status TEXT NOT NULL, store_path TEXT, reasons TEXT,
        untrusted_flags TEXT, submitter TEXT, received_at TEXT NOT NULL,
        UNIQUE(source_path, sha256))""",
    """CREATE INDEX IF NOT EXISTS archive_sha ON archive_items(sha256)""",
    """CREATE TABLE IF NOT EXISTS transfers (
        id INTEGER PRIMARY KEY AUTOINCREMENT, item_sha256 TEXT NOT NULL, item_name TEXT NOT NULL,
        route TEXT NOT NULL, destination TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at REAL NOT NULL DEFAULT 0, approval_id INTEGER, remote_id TEXT, remote_md5 TEXT,
        remote_size INTEGER, readback TEXT, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        UNIQUE(item_sha256, route, destination))""",
    """CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, params TEXT NOT NULL, requested_by TEXT NOT NULL,
        state TEXT NOT NULL, decided_by TEXT, reason TEXT, consumed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, decided_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
        body TEXT, mission_id TEXT, acknowledged INTEGER NOT NULL DEFAULT 0, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pet_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, state TEXT NOT NULL, cause TEXT, at_epoch REAL NOT NULL,
        acknowledged INTEGER NOT NULL DEFAULT 0, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS qa_runs (
        run_key TEXT PRIMARY KEY, run_id TEXT NOT NULL, mission_id TEXT, status TEXT NOT NULL, exit_code INTEGER,
        seal_ok INTEGER NOT NULL, sums_ok INTEGER NOT NULL, files INTEGER, manifest_sha256 TEXT,
        imported_from TEXT NOT NULL, verdict TEXT NOT NULL, details TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS qa_assignments (
        id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT NOT NULL, suite TEXT NOT NULL, assignee TEXT NOT NULL,
        reviewer TEXT NOT NULL, state TEXT NOT NULL, result_ref TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS defects (
        defect_id TEXT PRIMARY KEY, title TEXT NOT NULL, product TEXT NOT NULL, severity TEXT NOT NULL,
        status TEXT NOT NULL, release_blocker INTEGER NOT NULL, evidence TEXT, source TEXT, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pbt_evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT, tool TEXT NOT NULL, product TEXT, mission_id TEXT, file_name TEXT NOT NULL,
        file_sha256 TEXT NOT NULL, result TEXT NOT NULL, summary TEXT, at TEXT NOT NULL, UNIQUE(file_sha256, tool))""",
    """CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS audit (
        seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT,
        detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS id_alloc (
        idem_key TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, channel TEXT NOT NULL, mission_id TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS browser_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, origin TEXT, conversation_ref TEXT,
        payload_sha256 TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS memory_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL, args TEXT NOT NULL, state TEXT NOT NULL,
        error TEXT, at TEXT NOT NULL)""",
]

# --- RC2 (schema v2): modules K-R. Additive only; v1 tables are unchanged. ---
SCHEMA_V2 = [
    """CREATE TABLE IF NOT EXISTS browser_sessions (
        session_id TEXT PRIMARY KEY, profile TEXT NOT NULL, agent_id TEXT NOT NULL, mission_id TEXT,
        state TEXT NOT NULL, last_url TEXT, restarts INTEGER NOT NULL DEFAULT 0, pid INTEGER,
        detail TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS browser_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT, decision TEXT NOT NULL, reason TEXT, page_url TEXT, result_sha256 TEXT, evidence_path TEXT,
        at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS browser_steps (
        step_key TEXT PRIMARY KEY, session_id TEXT NOT NULL, mission_id TEXT, action TEXT NOT NULL,
        state TEXT NOT NULL, detail TEXT, at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS browser_downloads (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, mission_id TEXT, name TEXT NOT NULL,
        source_url TEXT, local_path TEXT, sha256 TEXT, size INTEGER, state TEXT NOT NULL, archive_status TEXT,
        at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS challenges (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, mission_id TEXT, kind TEXT NOT NULL, vendor TEXT,
        url TEXT, state TEXT NOT NULL, signals TEXT, mode TEXT NOT NULL, moved_mission INTEGER NOT NULL DEFAULT 0,
        resolved_by TEXT, created_at TEXT NOT NULL, resolved_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS mission_lanes (
        mission_id TEXT NOT NULL, lane TEXT NOT NULL, state TEXT NOT NULL, reason TEXT, updated_at TEXT NOT NULL,
        PRIMARY KEY (mission_id, lane))""",
    """CREATE TABLE IF NOT EXISTS mission_controls (
        mission_id TEXT PRIMARY KEY, paused INTEGER NOT NULL, by_actor TEXT NOT NULL, reason TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS gw_notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, dedupe_key TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
        priority TEXT NOT NULL, title TEXT NOT NULL, body TEXT, mission_id TEXT, repeat_count INTEGER NOT NULL DEFAULT 1,
        created_epoch REAL NOT NULL, last_epoch REAL NOT NULL, created_at TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS gw_notifications_dedupe ON gw_notifications (dedupe_key, last_epoch)""",
    """CREATE TABLE IF NOT EXISTS gw_deliveries (
        id INTEGER PRIMARY KEY AUTOINCREMENT, notification_id INTEGER NOT NULL, target TEXT NOT NULL,
        status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_epoch REAL NOT NULL, last_error TEXT,
        receipt_at TEXT, updated_at TEXT NOT NULL, UNIQUE (notification_id, target))""",
    """CREATE TABLE IF NOT EXISTS remote_pairing (
        code_hash TEXT PRIMARY KEY, scopes TEXT NOT NULL, created_by TEXT NOT NULL, expires_epoch REAL NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS remote_devices (
        device_id TEXT PRIMARY KEY, name TEXT NOT NULL, scopes TEXT NOT NULL, settings TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
        expires_epoch REAL NOT NULL, paired_at TEXT NOT NULL, last_seen_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS remote_sessions (
        session_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, expires_epoch REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS remote_nonces (
        device_id TEXT NOT NULL, nonce TEXT NOT NULL, at_epoch REAL NOT NULL, PRIMARY KEY (device_id, nonce))""",
    """CREATE TABLE IF NOT EXISTS remote_confirms (
        confirm_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, action TEXT NOT NULL, params TEXT NOT NULL,
        expires_epoch REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ops_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, idem_key TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, payload TEXT NOT NULL,
        mission_id TEXT, agent_id TEXT, status TEXT NOT NULL, irreversible INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL, run_epoch REAL NOT NULL,
        lease_epoch REAL, checkpoint TEXT, result TEXT, last_error TEXT, wait_reason TEXT, provider TEXT,
        cost_units REAL NOT NULL DEFAULT 0, approval_id INTEGER, created_by TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ops_jobs_due ON ops_jobs (status, run_epoch)""",
    """CREATE TABLE IF NOT EXISTS ops_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, attempt INTEGER NOT NULL, outcome TEXT NOT NULL,
        detail TEXT, started_at TEXT NOT NULL, ended_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS ops_schedules (
        name TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, interval_seconds INTEGER, daily_at TEXT,
        enabled INTEGER NOT NULL DEFAULT 1, next_epoch REAL NOT NULL, last_slot TEXT, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS agent_availability (
        agent_id TEXT PRIMARY KEY, available INTEGER NOT NULL, reason TEXT, since TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS recovery_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, trigger TEXT NOT NULL, kind TEXT NOT NULL, target TEXT,
        action TEXT NOT NULL, outcome TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS api_usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, model TEXT, units REAL NOT NULL,
        day TEXT NOT NULL, month TEXT NOT NULL, job_id INTEGER, mode TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS api_health (
        provider TEXT PRIMARY KEY, consecutive_failures INTEGER NOT NULL DEFAULT 0, open_until REAL NOT NULL DEFAULT 0,
        last_ok TEXT, last_error TEXT, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS rc_defects (
        defect_id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL, component TEXT NOT NULL,
        scope TEXT NOT NULL, reproduction TEXT NOT NULL, raw_evidence TEXT NOT NULL, root_cause TEXT,
        proposed_correction TEXT, regression_tests TEXT NOT NULL, rc2_status TEXT NOT NULL, source TEXT NOT NULL,
        reported_by TEXT NOT NULL, verified_by TEXT, patch_sha256 TEXT, flags TEXT, history TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
]


# --- RC2.2: one additive table (OC-RC2-001 persistent replay retry state). schema_version stays 2:
# no existing table/column changes; RC2.1 ignores this table (see MIGRATION.md / ROLLBACK.md).
SCHEMA_RC22 = [
    """CREATE TABLE IF NOT EXISTS memory_outbox_retry (
        outbox_id INTEGER PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, next_epoch REAL NOT NULL DEFAULT 0,
        last_error TEXT, updated_at TEXT NOT NULL)""",
]


# --- RC2.3: additive tables + index (D1 / OC-RC2-001 mirror ordering, perf E). schema_version stays 2; RC2.2 ignores them.
# mission_id -> highest Secretary mission version whose state is CONFIRMED in Agent-Memory (written only after
# the Agent-Memory call returned). Lost on rollback without harm: replay then re-applies the current state.
SCHEMA_RC23 = [
    """CREATE TABLE IF NOT EXISTS memory_mirror_hw (
        mission_id TEXT PRIMARY KEY, version INTEGER NOT NULL, state TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    # RC2.3 (performance E / OC RCA-6): replay, due() and status() select by state ordered by id; RC2.2 scanned
    # the whole table each time. Additive index; RC2.2 ignores it (an index never changes query results).
    """CREATE INDEX IF NOT EXISTS memory_outbox_state_id ON memory_outbox(state, id)""",
    # RC2.3 (rollback compatibility): the snapshot version of a queued mission mirror lives here, NOT in the
    # outbox args, so RC2.2 can still replay RC2.3 rows after a rollback (it calls _mirror_live(**args)).
    """CREATE TABLE IF NOT EXISTS memory_outbox_mirror_version (
        outbox_id INTEGER PRIMARY KEY, version INTEGER NOT NULL)""",
]


class Store:
    """Thread-safe wrapper.

    RC2.3 (performance A): RC2.2 opened, configured (3 PRAGMAs) and closed a new SQLite connection for EVERY
    query and transaction (OC: 5023 connections for 5000 replayed operations; on Windows each open is also
    scanned by Defender). All access was - and is - serialised by self._lock, so one connection per Store is
    reused under that lock. Durability is unchanged: WAL, synchronous=FULL and one BEGIN IMMEDIATE ... COMMIT
    per tx(). A tx() nested in the same thread becomes a SAVEPOINT (RC2.2 would have deadlocked on its own
    write lock). The connection is dropped and reopened after any error that is not a lock/busy error, and
    closed by close() (Secretary.shutdown)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db: sqlite3.Connection | None = None
        self._depth = 0
        self.stats = {"connections_opened": 0, "transactions": 0}
        with self.tx() as db:
            for stmt in SCHEMA + SCHEMA_V2 + SCHEMA_RC22 + SCHEMA_RC23:
                db.execute(stmt)
            row = db.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
            if row is None:
                db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            elif int(row["v"]) < SCHEMA_VERSION:
                # Additive migration v1 -> v2 (new tables only). Recorded for ROLLBACK/MIGRATION.md.
                db.execute("UPDATE meta SET v=? WHERE k='schema_version'", (str(SCHEMA_VERSION),))
                db.execute("INSERT OR REPLACE INTO meta VALUES ('migrated_from', ?)", (row["v"],))
            elif int(row["v"]) > SCHEMA_VERSION:
                raise RuntimeError("state database is from a newer release; refusing to start (see MIGRATION.md)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _conn(self) -> sqlite3.Connection:
        """The shared connection (caller holds self._lock)."""
        if self._db is None:
            self._db = self._connect()
            self.stats["connections_opened"] += 1
        return self._db

    def _drop(self) -> None:
        db, self._db = self._db, None
        if db is not None:
            try:
                db.close()
            except sqlite3.Error:
                pass

    @staticmethod
    def _transient(exc: BaseException) -> bool:
        msg = str(exc).lower()
        return isinstance(exc, sqlite3.OperationalError) and ("locked" in msg or "busy" in msg)

    @contextmanager
    def tx(self):
        with self._lock:
            db = self._conn()
            if self._depth:  # nested in the same thread: savepoint inside the open transaction
                name = f"sp{self._depth}"
                db.execute(f"SAVEPOINT {name}")
                self._depth += 1
                try:
                    yield db
                except BaseException:
                    db.execute(f"ROLLBACK TO {name}")
                    db.execute(f"RELEASE {name}")
                    raise
                else:
                    db.execute(f"RELEASE {name}")
                finally:
                    self._depth -= 1
                return
            try:
                db.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                if not self._transient(exc):
                    self._drop()
                raise
            self._depth = 1
            try:
                yield db
            except BaseException as exc:
                try:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                except sqlite3.Error:
                    self._drop()
                    raise exc
                if isinstance(exc, sqlite3.Error) and not self._transient(exc):
                    self._drop()
                raise
            else:
                try:
                    db.execute("COMMIT")
                    self.stats["transactions"] += 1
                except sqlite3.Error as exc:
                    try:
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    if not self._transient(exc):
                        self._drop()
                    raise
            finally:
                self._depth = 0

    def query(self, sql: str, args=()) -> list[dict]:
        with self._lock:
            db = self._conn()
            try:
                return [dict(r) for r in db.execute(sql, args).fetchall()]
            except sqlite3.Error as exc:
                if not self._transient(exc) and not self._depth:
                    self._drop()
                raise

    def close(self) -> None:
        """Close the shared connection (it is reopened on the next use)."""
        with self._lock:
            if not self._depth:
                self._drop()

    def one(self, sql: str, args=()):
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def meta_get(self, key: str, default=None):
        row = self.one("SELECT v FROM meta WHERE k=?", (key,))
        return row["v"] if row else default

    def meta_set(self, key: str, value: str) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO meta VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))

    def backup_to(self, dest: Path) -> None:
        """Consistent online copy (SQLite backup API); never overwrites."""
        dest = Path(dest)
        if dest.exists():
            raise FileExistsError(str(dest))
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            src = self._connect()
            dst = sqlite3.connect(dest)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()

    def integrity(self) -> str:
        row = self.one("PRAGMA integrity_check")
        return list(row.values())[0] if row else "unknown"
