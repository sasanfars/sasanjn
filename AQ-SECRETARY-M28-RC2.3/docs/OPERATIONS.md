# Continuous operations (O), Notification Gateway (P), Autonomous Recovery (Q), API Pool readiness (R)

## O — Operations engine (`aqsec/ops.py`, Desktop tab **Operations**)

- **Durable queue.** `ops_jobs` in SQLite (WAL, `synchronous=FULL`).
  - Every job has a unique `idem_key`, so enqueueing the same work twice returns the existing job.
  - Job states: `queued → leased → running → succeeded | failed | unknown | interrupted | cancelled`. A job in cooldown is `queued` with a later `run_epoch`.
- **Concurrency.**
  - `max_concurrent` (3) and `max_per_agent` (1).
  - A job whose agent is busy, offline or blocked is skipped, and other agents' jobs proceed: one blocked agent never stops the others.
  - Paused missions only hold their own jobs.
- **Leases and checkpoints.**
  - Leases last `lease_seconds` (900). Jobs write checkpoints.
  - After a restart, expired leases are recovered:
    - reversible jobs are re-queued
    - **irreversible jobs become `unknown`** and wait for an operator decision ("It succeeded", "It failed", "Retry (I verified)")
- **Retries.**
  - `default_max_attempts` (5), with exponential cooldown from 30 s up to 1 h.
  - Network errors are classified as transient, and a network-degraded flag is shown.
- **Scheduler.** Interval or daily schedules, for **reversible job kinds only**. Each slot is idempotent, so a restart never runs a slot twice.
- **Resources.**
  - Admission control stops leasing new jobs when free disk drops below `min_disk_free_mb` (500) or Secretary RSS exceeds `max_rss_mb` (512).
  - The Operations tab shows the current values.
- **Permissions and budget.** Every job kind maps to a permission. Provider jobs need an explicit single-use `provider.invoke` approval and a budget check in module R.
- **Safe shutdown.** Leasing stops, running jobs get a grace period, and interrupted jobs are marked for recovery.

## P — Notification Gateway (`aqsec/gateway.py`, Desktop tab **Gateway**)

- **One entry point:** `publish(source, kind, title, body, priority, mission_id, dedupe_key)`.
  - Sources: Secretary, PET, browser controller, agent registry, missions, QA, archive, security guardian.
- **Routing** (`gateway.routes`): rules by minimum priority to targets: `desktop` (PET and notification list), `log` (JSONL), `mock`, `mobile:<device_id>` / `mobile:*`.
- **Dedupe.** Within 300 s the same key only increments `repeat_count`. A higher priority escalates the existing notification.
- **Offline queue.** Mobile deliveries wait until the phone polls (TTL 7 days).
  - Receipts (`sent → delivered → acked`) are idempotent.
  - Un-receipted deliveries are offered again after 60 s (at least once).
  - Revoking a device purges its queue.
- **Sleep mode.** Per device. Non-critical deliveries are held during the window; **critical always goes through**.
- **External transports** (email, SMS, messengers, push services): **not enabled.** `test_external_transports_not_enabled` checks this. Transports are pluggable for later, authorized use.

## Q — Autonomous recovery (`aqsec/recovery.py`, Desktop tab **Recovery**)

Runs at startup and on demand (`POST /api/recovery/run`):

| Situation | Action |
|---|---|
| Browser closed or crashed, MCP dead | Restart the session with the same profile, then GET-only re-navigation. Pending submit steps stay deduped. |
| Network loss | Ops cooldown and degraded flag; browser actions fail closed |
| Interrupted download | Partial file discarded, never ingested; logged |
| Failed or interrupted upload | `unknown`, then **readback first** (the remote copy is verified by md5/size). Re-upload only after a proven mismatch. Manual routes need a human readback. |
| Expired login session | Manual-authentication request to the owner (PET and phone) |
| Agent unavailable | Agent marked unavailable; its jobs wait; others continue |
| Incomplete QA tests | Flagged as `incomplete`, never reported as passed |
| System restart | All of the above, plus lease recovery, the audit-chain check and the `previous_shutdown: unclean` report |

**Rule:** an irreversible operation whose outcome is unknown is **never** repeated automatically.

## R — API Pool readiness (`aqsec/apipool.py`, `config/api-pool.example.json`, Desktop tab **API pool**)

- **Provider records:** capabilities, models, data classes allowed, budget, `authorized` flag, `failover_allowed`.
- **Selection:**
  - only `authorized` providers whose capability and data class match, within budget, with a closed circuit
  - circuit breaker: 3 failures open it for 300 s
  - failover only to providers that also allow it
- **Import** (`POST /api/apipool/import`) takes the owner's own API test results. **Importing never authorizes a provider** (`test_import_pool_results_never_authorizes`). The owner's API research is not duplicated here.
- **Transport is a mock only.** No external provider is ever called by RC2.
