"""Extension schema: additive tables created in the extension's own SQLite database.

The extension reuses the verified RC2.3 `Store` (WAL, synchronous=FULL, one
shared connection, BEGIN IMMEDIATE transactions) pointed at its OWN database
file (`state-multisec/multisec.sqlite3`), so RC2.3's operational state database
is never touched. All tables are prefixed `ms_` and are additive only.
"""

from __future__ import annotations

SCHEMA_MS = [
    """CREATE TABLE IF NOT EXISTS ms_secretaries (
        sec_id TEXT PRIMARY KEY, dept TEXT NOT NULL, principal TEXT NOT NULL, title TEXT NOT NULL,
        state TEXT NOT NULL, last_activated REAL, last_active REAL, jobs_done INTEGER NOT NULL DEFAULT 0,
        simulated INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_missions (
        mission_id TEXT PRIMARY KEY, dept TEXT NOT NULL, sec_id TEXT NOT NULL, title TEXT NOT NULL,
        project TEXT, state TEXT NOT NULL, agent TEXT, priority TEXT NOT NULL DEFAULT 'normal',
        idem_key TEXT NOT NULL UNIQUE, result TEXT, checkpoint TEXT, attempts INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ms_missions_dept_state ON ms_missions (dept, state)""",
    """CREATE TABLE IF NOT EXISTS ms_queue_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT NOT NULL, dept TEXT NOT NULL,
        from_state TEXT, to_state TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_artifact_locks (
        artifact_key TEXT PRIMARY KEY, dept TEXT NOT NULL, sec_id TEXT NOT NULL, source TEXT NOT NULL,
        at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_conflicts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, subject TEXT NOT NULL,
        requester TEXT NOT NULL, owner TEXT, detail TEXT, state TEXT NOT NULL DEFAULT 'open',
        resolution TEXT, at TEXT NOT NULL, resolved_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS ms_dept_memory (
        id INTEGER PRIMARY KEY AUTOINCREMENT, dept TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL,
        content TEXT NOT NULL, mission_id TEXT, at TEXT NOT NULL, UNIQUE(dept, key))""",
    """CREATE TABLE IF NOT EXISTS ms_knowledge (
        entry_id TEXT PRIMARY KEY, title TEXT NOT NULL, content TEXT NOT NULL, source TEXT NOT NULL,
        sha256 TEXT NOT NULL, status TEXT NOT NULL, approval_id INTEGER, proposed_by TEXT NOT NULL,
        approved_by TEXT, content_hash_key TEXT NOT NULL UNIQUE, at TEXT NOT NULL, approved_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS ms_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, from_sec TEXT NOT NULL, to_sec TEXT NOT NULL,
        kind TEXT NOT NULL, subject TEXT NOT NULL, payload TEXT, state TEXT NOT NULL DEFAULT 'pending',
        reply TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_budgets (
        dept TEXT PRIMARY KEY, model_units_max REAL NOT NULL, tool_units_max REAL NOT NULL,
        model_used REAL NOT NULL DEFAULT 0, tool_used REAL NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_jobs (
        job_id INTEGER PRIMARY KEY AUTOINCREMENT, dept TEXT NOT NULL, mission_id TEXT NOT NULL,
        kind TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        checkpoint TEXT, idem_key TEXT UNIQUE, result TEXT, error TEXT,
        created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, updated_at TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ms_jobs_dept_state ON ms_jobs (dept, state)""",
    """CREATE TABLE IF NOT EXISTS ms_evaluations (
        eval_id TEXT PRIMARY KEY, dept TEXT NOT NULL, mission_id TEXT, provider TEXT NOT NULL,
        model TEXT, capability TEXT NOT NULL, score REAL NOT NULL, verdict TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT 'unverified-model-output', evidence_sha256 TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_products (
        product_id TEXT PRIMARY KEY, dept TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL,
        release_state TEXT NOT NULL DEFAULT 'no-go', qa_state TEXT NOT NULL DEFAULT 'not-started',
        open_defects INTEGER NOT NULL DEFAULT 0, notes TEXT, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_reports (
        report_id TEXT PRIMARY KEY, dept TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
        body TEXT NOT NULL, evidence_sha256 TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id TEXT NOT NULL UNIQUE, dept TEXT NOT NULL,
        mission_id TEXT, kind TEXT NOT NULL, sha256 TEXT NOT NULL, content TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_estop (
        id INTEGER PRIMARY KEY CHECK (id = 1), active INTEGER NOT NULL, by_actor TEXT NOT NULL, reason TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_recovery_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT,
        at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS ms_resource_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, phase TEXT NOT NULL, detail TEXT, at TEXT NOT NULL)""",
]

ESTOP_ROW_ID = 1
