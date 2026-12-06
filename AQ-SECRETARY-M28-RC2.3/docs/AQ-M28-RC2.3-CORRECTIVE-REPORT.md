# AQ-M28 RC2.3 corrective and performance report (0.29.0-rc2.3)

Mission: AQ-M28-ARENA-RC23-CORRECTIVE-ENGINEERING-20261205-V1 (P0, isolated, offline, mock-only).
Base: RC2.2 (`AQ-SECRETARY-M28-RC2.2.zip`, sha256 `c529a1cf92c255233775c8d5b220367a2c85a4584db4f943a2fd5bbce6668ea8`).
Scope: correctness fixes for the defects OpenCode reproduced on Windows, plus performance work on start-up and
recovery. No new architecture, no new dependencies, no Modular Evolution features. The protected core
(AQ-CORE-LOCK-001, Option E, Agent-Memory, Hub/UAF, Mission Runner) is unchanged. Agent-Memory is still
called only through its public interface.

**Platform statement.** Every result in this report comes from Linux (Debian 12, Python 3.11.2, SQLite
3.40.1, 2 vCPU). Linux results are engineering evidence, not Windows acceptance. Code paths that exist
only on Windows (icacls, GetNamedSecurityInfoW, SetNamedSecurityInfoW) did not run. Windows acceptance is
OpenCode's job: see `WINDOWS-ACCEPTANCE-RC2.3.md`.

## 1. Inputs

| Input | Status |
|---|---|
| A: RC2.2 zip | verified (sha256 equals the RC2.2 release; zip CRC OK) |
| B: Windows acceptance evidence (556 members) | verified: CRC, safe paths, hashes. ACL records used for D2/rollback. |
| C: targeted defect and performance evidence (515 members / 514 hashes) | verified 515/515. Its pristine tree is identical to Input A, and its Agent-Memory copy is identical to the frozen components. |
| D: runtime profile zip (66,673,888 B, sha256 `57a83263…0737220`) | **NOT FOUND** in either authorised Drive folder. Nothing was substituted. Flame graphs and charts that only D contains could not be reconciled; the raw cProfile and benchmark data in C were used instead. |

## 2. Status per finding

Statuses: FIX-PROPOSED, LINUX-VERIFIED, WINDOWS-ACCEPTANCE-PENDING. Only an independent verifier can close
a finding.

| ID | Finding | Root cause (short) | Status |
|---|---|---|---|
| D1 / OC-RC2-001 | A stale queued mission snapshot overwrote a newer IN_PROGRESS state with PENDING | Replay applied a queued snapshot as-is, with no revision check | FIX-PROPOSED, LINUX-VERIFIED (OC test PASS), WINDOWS-ACCEPTANCE-PENDING |
| D2a / OC-RC2-002a | An explicit AU ACE survived remediation | `/inheritance:r` removes only inherited ACEs; the explicit grant was copied to every child by `/reset /T` | FIX-PROPOSED, WINDOWS-ACCEPTANCE-PENDING (OC test is Windows-only) |
| D2b / OC-RC2-002b | S-1-5-113 (Local account) was not detected | Short deny-list of "broad" SIDs | FIX-PROPOSED, WINDOWS-ACCEPTANCE-PENDING |
| D2-rollback | `icacls /restore` failed with error 1300; 12 objects differed | `/restore` needs SeRestorePrivilege | FIX-PROPOSED, WINDOWS-ACCEPTANCE-PENDING |
| D3a / NB-1 | Quarantine bytes were indexed under the wrong hash | The copy was skipped when the destination name existed, so the old bytes were trusted | FIX-PROPOSED, LINUX-VERIFIED, WINDOWS-ACCEPTANCE-PENDING |
| D3b | A missing archive raised uncaught and the transfer stayed pending | `hash_file` ran outside the transfer's try block | FIX-PROPOSED, LINUX-VERIFIED, WINDOWS-ACCEPTANCE-PENDING |
| D4a / ARENA-RC2-004a | A NUL token was accepted, and the matching header got 200 | Length-only token check | FIX-PROPOSED, LINUX-VERIFIED, WINDOWS-ACCEPTANCE-PENDING |
| D4b / ARENA-RC2-004b | BOM, multi-line and invalid-UTF-8 token files were accepted | Same as D4a | FIX-PROPOSED, LINUX-VERIFIED, WINDOWS-ACCEPTANCE-PENDING |
| PERF (RCA-6) | 69.8 s blocking start-up at 5000 backlog rows (Windows) | Unbounded blocking replay, a new connection per Store call, a commit per row, no outbox index, global API lock held during replay | FIX-PROPOSED, LINUX-MEASURED, WINDOWS-ACCEPTANCE-PENDING |
| HTTP leading-space case | — | Harness false positive: the HTTP server strips optional header whitespace | not a defect, not counted |

OpenCode's unchanged targeted tests on Linux, run with the Python environment that includes `mcp`:

| Case | RC2.2 | RC2.3 |
|---|---|---|
| D1 | FAIL | PASS |
| D2a, D2b | NOT RUNNABLE on Linux (needs icacls) | NOT RUNNABLE on Linux |
| D3a, D3b | FAIL | PASS |
| D4a, D4b | PASS on Linux (incidental: the Linux harness path differs; the defect is real and is reproduced by Arena's own tests) | PASS |

## 3. Fixes

### D1: ordered, convergent mission mirroring (`memory.py`, `missions.py`, `store.py`)
- Every mirror call writes the Secretary's **current** mission state, never the queued snapshot. The
  outcome is state-based and idempotent: duplicates, delays and out-of-order delivery all converge on the
  newest state. There is no state ranking, so legitimate backward moves such as IN_PROGRESS → HOLD →
  IN_PROGRESS are mirrored.
- `memory_mirror_hw` records the highest mission version confirmed in Agent-Memory, written only after
  the call has returned. A queued snapshot at or below that version is recorded as `done` /
  `superseded:vN<=vM` without touching Agent-Memory.
- Mirroring runs under a mirror lock and re-checks the version after each write; a concurrent
  transition is re-applied. It still never overwrites a CONFLICT (a different mission under the same ID).
- The snapshot version is stored beside the outbox row (`memory_outbox_mirror_version`), so that the row
  keeps the RC2.2 argument format. The rollback drill found that RC2.2 dead-lettered rows that carried
  the version inside their arguments (fixed by p06b).

### D2: Windows key-file ACLs (`winacl.py`, `security.py`, `cli.py`)
- **Allow-list classification** by SID, independent of display language: only SYSTEM, Administrators, the
  running account and `security.trusted_key_sids` may hold rights. OWNER RIGHTS counts as trusted only if
  the owner is trusted; CREATOR OWNER only on inherit-only ACEs. Everything else is reported, including
  S-1-5-113, S-1-5-114, AU, BU, WD, app-package SIDs and other local users. If the running account cannot
  be determined, the check fails closed.
- `keys acl-plan` reads the current DACL of the state directory and adds `/remove:g` for every explicit
  grant to an untrusted SID. It prints `python -E` instead of `-I` (`-I` made the printed commands fail).
  It remains print-only and scope-guarded.
- Privilege-free rollback: `keys acl-rollback` (read-only analysis), then either
  `icacls <state> /reset /T /C` (exact for a default install, verified against B's backups: `D:AI`
  everywhere) or `keys acl-restore [--apply]` (DACL-only `SetNamedSecurityInfoW`; needs only WRITE_DAC).
  `keys acl-verify` compares every object with the backup.

### D3: archive, quarantine and transfers (`util.py`, `archive.py`)
- `write_exclusive` / `copy_exclusive` / `install_verified_copy` write to a temporary file, fsync, verify
  the hash, then link or rename atomically. An existing destination with different bytes is moved to
  `.integrity-preserved/` and is never trusted or deleted. The index hash is always the hash of the bytes
  actually stored.
- Transfer preflight: a missing local object marks the transfer `failed` with
  `local-store-unavailable`, plus a recovery event and an audit entry. Any other `OSError` is retried with
  backoff. There is no success without read-back.

### D4: authentication material (`security.py`, `server.py`, `remote.py`, `browser.py`, `cli.py`)
- `text_secret_problem` validates the full format: no BOM; one line (a single trailing LF or CRLF is
  allowed); ASCII only; no control or NUL bytes; no surrounding whitespace; alphabet `[A-Za-z0-9_-]`;
  length 32–512. `master_key_problem` requires exactly 32 bytes that are not degenerate.
- `serve` refuses malformed files with exit 3. A malformed `remote/master.key` makes every command exit
  5 with a short diagnosis. Header comparison uses `header_token_ok` plus `compare_digest`, so a malformed
  header gets 401. Messages never contain key material.

## 4. Performance (areas A–E)

| Area | Change |
|---|---|
| A, connection reuse | One SQLite connection per Store, reused under the existing Store lock (RC2.2 serialised access with the same lock). A nested `tx()` becomes a SAVEPOINT. The connection is dropped after non-transient errors, and closed at shutdown. |
| B, batching | Replay outcomes are recorded in groups (`memory.group_commit_rows`, default 32), only after Agent-Memory has returned. Retry or failed outcomes flush at once. Crash window: at most k rows are re-applied, and Agent-Memory deduplicates them. Durability is unchanged: WAL, `synchronous=FULL`, `BEGIN IMMEDIATE`/`COMMIT`. |
| C, bounded start-up | Start-up replays for up to `memory.startup_replay_budget_seconds` (default 2 s); a background thread continues. Readiness is reported as `starting`, `recovering` or `ready`. Recovery-dependent endpoints answer 503 while recovering. E-STOP pauses the replay, and shutdown stops it between two rows. `null` restores the RC2.2 behaviour. |
| D, API lock scope | `tick()` replays outside the global API lock (single-flight replay lock, mirror lock, short Store transactions). |
| E, plans and indexes | Index `memory_outbox_state_id(state, id)`; `group_commit_rows` clamped to 1–500. |

Linux medians, 3 repetitions, identical fixtures, unprofiled (no SQLite trace hooks):

| N | RC2.2 start-up = ready (s) | RC2.3 start-up (s) | RC2.3 ready (s) | RC2.3 ready, blocking mode (s) | Replay ops/s, RC2.2 → RC2.3 |
|---|---|---|---|---|---|
| 100 | 0.635 | 0.470 | 0.470 | 0.469 | 359 → 852 |
| 500 | 1.732 | 0.943 | 0.943 | 0.928 | 367 → 865 |
| 1000 | 3.288 | 1.495 | 1.495 | 1.590 | 344 → 872 |
| 2000 | 6.252 | 2.349 | 2.897 | 2.907 | 339 → 786 |
| 5000 | 15.993 | 2.353 | 7.541 | 7.368 | 320 → 695 |

- With SQLite tracing (profiled): Secretary connections went from N+23 to **1**, and Secretary commits
  from N+6 to about N/32 + 8 (164 at N=5000).
- Agent-Memory connections and commits stay at N. They belong to the protected component's
  connection-per-call design and are now the dominant cost.
- Profiler (trace) overhead measured on the same machine: 1–5 %.
- API latency while a 1000-row backlog drains via `tick`, measured at the global lock:
  - GET /api/state: p50 590 ms on RC2.2 (it waited for the whole tick) versus 0.35 ms on RC2.3.
  - POST /api/missions: p50 6 ms → 12–38 ms, p95 up to 334 ms on RC2.3. Its Agent-Memory mirror call
    now contends with the concurrent replay for the Agent-Memory SQLite file, and SQLite's busy back-off
    adds the delay. This is a measured residual, not hidden.
- Full data: `PERFORMANCE-ENGINEERING-REPORT.md`, `BEFORE-AFTER-PERFORMANCE.csv` and
  `CROSS-PLATFORM-BENCHMARK-RESULTS.json`, delivered outside the package. The Windows baseline from C is
  69.77 s start-up and 68.46 s replay at 5000 on an i5-3450. No Windows RC2.3 number exists yet, and no
  Windows target is claimed.

## 5. Tests

- Full suite on Linux: **346 tests, OK, 3 skipped** (the real Playwright MCP tests, which need
  `AQ_PLAYWRIGHT_MCP`). Log: `docs/test-logs/rc2.3/unittest-full-linux.log`.
- New tests:
  - `tests/test_rc23_corrective.py` (56): D1 ordering including threads, restart, flapping and
    legitimate backward moves; the ACL allow-list, plan and rollback logic with injected readers and
    writers; quarantine integrity; atomic writes; transfer failures; token format; serving with malformed
    material.
  - `tests/test_rc23_performance.py` (22): connection reuse and savepoints; group commit, including a
    DB failure mid-batch and a real Agent-Memory process killed after the effects but before the batch
    commit; bounded start-up; 503 while recovering; shutdown and E-STOP during recovery; tick and
    background single-flight; lock scope; use of the index; configuration bounds.

## 6. Migration and rollback

`MIGRATION.md` and `ROLLBACK.md` have RC2.3 sections. All schema changes are additive and
`schema_version` stays 2. The Linux drill (RC2.2 state → RC2.3 → reopen → RC2.3 with a pending backlog →
RC2.2 → RC2.3) ended with all rows `done`, both integrity checks `ok` and the audit chain intact.

## 7. Limitations

- No Windows execution by Arena: D2a, D2b and the rollback are FIX-PROPOSED only.
- Input D was missing.
- Mock uploader only; nothing is claimed about real Drive or GitHub.
- Agent-Memory's per-call connections are unchanged, because the component is protected.
- The POST latency residual (section 4).
- Wall time minus CPU time is not interpreted as disk wait.
