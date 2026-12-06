# MULTI-SECRETARY-ARCHITECTURE
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1 · **Extension version:** 1.0.0-msec-rc1 · **Baseline:** AQ-Secretary M28 RC2.3 (unchanged)

## 1. Decision: one lightweight runtime, five logical profiles

Mission §4 asks for one lightweight Secretary runtime supporting multiple logical secretary profiles and explicitly forbids five heavy independent runtimes unless evidence demands them. Evidence from the capability reconciliation (EXISTING-CAPABILITY-MATRIX.md) shows RC2.3 already provides: durable SQLite store (WAL/FULL), agent registry, approvals, hash-chained audit, notification gateway, deterministic intel mock, and ops semantics. What is missing is *departmental coordination*: scoping, isolation, ownership, budgets and a multi-secretary view.

**Therefore the delivered architecture is:**

```
┌────────────────────────────── owner (operator token) ──────────────────────────────┐
│  multisec dashboard (:8739)  →  /api/ms/* (token)  →  E-STOP, approvals, missions   │
│  (companion server; RC2.3 server.py untouched; reuses RC2.3 ui/style.css tokens)    │
└───────────────────────────────────────┬────────────────────────────────────────────┘
                                        │
┌───────────────────────────────────────▼────────────────────────────────────────────┐
│                       multisec.Kernel  (ONE process, ONE store)                    │
│                                                                                    │
│  Governor            DepartmentPermissions      SecretaryBus      Queues           │
│  shared pool (N)     dept-scoped deny-by-       comm matrix       per-dept caps,   │
│  budgets, estop      default + artifact         escalation→SEC-00 idem keys,      │
│  idle activation     write-lock registry        conflict msgs     backpressure     │
│        │                    │                        │                │             │
│  ┌──────▼──────────────────────▼────────────────────────▼────────────────▼───────┐  │
│  │               five logical secretaries (stateless behavior modules)           │  │
│  │  SEC-00 coordination   SEC-01 api-intelligence   SEC-02 commercial-product    │  │
│  │  SEC-03 product-development   SEC-04 knowledge-innovation                     │  │
│  └───────────────────────────────────────┬───────────────────────────────────────┘  │
│                                          │                                          │
│  Store (aqsec.store, WAL, sync=FULL)  ───►  state-multisec/multisec.sqlite3        │
│  aqsec tables (agents, audit, approvals, notifications, defects …)  +  ms_* tables │
└────────────────────────────────────────────────────────────────────────────────────┘
                    │ imports, byte-identical, never modified
            ┌───────▼────────┐
            │  AQ-SECRETARY-  │  aqsec (RC2.3, 0.29.0-rc2.3)
            │  M28-RC2.3/     │  Store · Registry · DefectRegister · Approvals ·
            └────────────────┘  Notifications · intel.MockProvider · audit chain
```

RC2.3 remains runnable exactly as delivered; the extension never writes into RC2.3's own state DB (`state/secretary.sqlite3`). Composition over modification.

## 2. Components

| Component | File | Responsibility |
|---|---|---|
| Profile set | `multisec/profiles.py` + `multisec_config/SECRETARY-PROFILES.json` | Single source of truth: identities, permissions, artifact ownership, comm matrix, budgets, runtime limits. Fail-closed validation (credential-like keys rejected; scope locked to `isolated-mock-only`; exactly five secretaries; operator-only actions unassignable) |
| Permissions core | `multisec/permissions.py` | Deny-by-default action checks per principal; department-targeted actions never cross departments; coordinator actions SEC-00-only; artifact write-lock registry (`ms_artifact_locks`) with profile-seeded ownership |
| Queues | `multisec/queues.py` | Missions (`ms_missions`) + jobs (`ms_jobs`) with UNIQUE idempotency keys, department namespace rule (`AQ-SEC01-…`), per-department queue caps (backpressure), durable checkpoints, restart re-queue |
| Memory | `multisec/memory.py` | Private departmental memory (`ms_dept_memory`, dept-filtered by construction) and shared authorized knowledge (`ms_knowledge`): only SEC-04 proposes, registration consumes a single-use owner approval; duplicates detected by content hash |
| Bus | `multisec/bus.py` | Cross-secretary messages (`ms_messages`) with communication matrix; escalations always to SEC-00 |
| Governor | `multisec/resources.py` | ONE shared bounded ThreadPoolExecutor; per-dept concurrency caps; per-dept model/tool budgets (exhaustion → `waiting-human` + owner notification); on-demand activation + idle-out; latched E-STOP |
| Secretaries | `multisec/secretaries.py` | The five behavior handlers (deterministic, idempotent, evidence-producing, mock-only) |
| Kernel | `multisec/kernel.py` | Facade: wiring, submission gates, tick/drain loop, restart recovery, evidence ledger, consolidated reporting, overview projection |
| Dashboard | `multisec/server.py` + `multisec/dashboard/` | Companion HTTP server (:8739): token-gated JSON API + UI on the RC2.3 design system; live tick loop; E-STOP; approval decisions; live §8 submission |
| Demo | `multisec/demo.py` | The full §8 synthetic validation with 16 checks and evidence pack |
| Benchmark | `multisec/benchmark.py` | Fresh-subprocess measurements for 1/3/5 profiles (boot / idle / load phases) |

## 3. Enforcement model (boundaries are code, not instructions)

1. **Identity:** every mutating call takes a `principal`. Unknown principal → deny. Principal ↔ department is 1:1 from the profile set.
2. **Action scope:** each profile holds an explicit permission list from the JSON. Unknown action → deny. Coordinator-only actions are additionally hard-checked (`COORDINATOR_ACTIONS`, SEC-00 only). Operator-only actions (`estop.clear`, `product.release.authorize`, `permissions.change`, `knowledge.approve`) are rejected by the profile loader itself.
3. **Department scope:** department-targeted actions require `target_dept == caller dept`; the mission namespace rule (`AQ-SECxx-…`) is enforced at creation.
4. **Artifact writes:** the write-lock registry (`ms_artifact_locks`, PRIMARY KEY) grants each artifact exactly one owning department; foreign claims raise `ArtifactConflict`, which the kernel records (`ms_conflicts`), escalates to SEC-00, notifies the owner, and blocks the job.
5. **Duplicates:** `UNIQUE(idem_key)` on missions plus per-handler namespace ownership; duplicate submission is refused, never queued.
6. **Memory isolation:** private rows are keyed by department and every read/write goes through methods bound to the caller's department; cross-department reads return nothing (tested).
7. **Shared knowledge:** writes restricted to the knowledge owner; publication requires a consumed single-use approval; approved entries readable by all secretaries (cross-project retrieval).
8. **Resources:** budgets are checked before execution; exhaustion parks jobs as `waiting-human` (no blind retry); concurrency is bounded by one shared pool; queue depth is capped (backpressure refuses).
9. **Emergency stop:** a single latched row (`ms_estop`); once raised: submits refused, running jobs parked with checkpoints, only the operator token can clear; survives restart.
10. **Audit & evidence:** every security-relevant action goes through the RC2.3 hash-chained audit (`audit_append/verify`) on the same DB; every handler emits `ms_evidence` rows with SHA-256 (dedupe by `evidence_id`).

## 4. Mission and job lifecycle

```
submit_mission(principal, AQ-SECxx-…, kind)          [gates: profile, handler owner, estop]
  → mission: queued   → job: queued
tick(): lease_jobs() [per-dept caps, FIFO] → shared pool → handler
  → done → mission completed (+ ms_evidence, ms_reports …)
  → budget gate fails → waiting-human (owner notified)
  → ArtifactConflict  → blocked + conflict recorded + SEC-00 escalation
  → other error       → failed (audited, never silent)
restart: Kernel(path) → recover(): running jobs → queued (attempts kept,
         checkpoints kept) → idempotent handlers re-run safely
estop:   running jobs → estopped (checkpoints preserved); clear → queued
```

## 5. Data model (additive `ms_*` tables only)

`ms_secretaries`, `ms_missions`, `ms_queue_events`, `ms_artifact_locks`, `ms_conflicts`, `ms_dept_memory`, `ms_knowledge`, `ms_messages`, `ms_budgets`, `ms_jobs`, `ms_evaluations`, `ms_products`, `ms_reports`, `ms_evidence`, `ms_estop`, `ms_recovery_events`, `ms_resource_log`. The RC2.3 tables in the same file (`agents`, `audit`, `approvals`, `notifications`, `defects`, …) are used read/write through the *unmodified* RC2.3 classes (Registry, DefectRegister, Approvals, Notifications) — no schema changes to them.

## 6. Cross-department communication matrix (from SECRETARY-PROFILES.json)

| From ↓ / To → | SEC-00 | SEC-01 | SEC-02 | SEC-03 | SEC-04 |
|---|---|---|---|---|---|
| SEC-00 | — | ✓ | ✓ | ✓ | ✓ |
| SEC-01 | ✓ | — | ✗ | ✗ | ✗ |
| SEC-02 | ✓ | ✗ | — | ✓ | ✗ |
| SEC-03 | ✓ | ✗ | ✓ | — | ✗ |
| SEC-04 | ✓ | ✗ | ✗ | ✗ | — |
| operator | ✓ (all) | ✓ | ✓ | ✓ | ✓ |

Escalations are always addressed to SEC-00. SEC-02 ↔ SEC-03 is enabled for release-readiness ↔ roadmap dependency coordination.

## 7. Failure, durability and recovery

- One SQLite DB per extension instance, WAL + `synchronous=FULL`, one shared connection, `BEGIN IMMEDIATE` transactions (verified RC2.3 Store code).
- Every job/mission transition is a row in `ms_queue_events`; every security action lands in the audit chain; evidence carries SHA-256 content hashes.
- Restart recovery re-queues in-flight jobs (attempts and checkpoints preserved); E-STOP latch survives restart; evidence is append-only (`INSERT … ON CONFLICT DO NOTHING` keeps replay idempotent).
- No irreversible operation exists in the extension: nothing deletes, nothing leaves the machine, nothing authorizes a release.

## 8. Relationship to RC2.3 (integration view)

- The extension is **separately versioned** (`multisec/version.py`, 1.0.0-msec-rc1) and **reversible**: delete `multisec/`, `multisec_config/`, `multisec_tests/`, `state-multisec/` and RC2.3 is untouched (see INTEGRATION-AND-ROLLBACK.md).
- The vendored baseline is verified byte-identical by a regression test and by the SHA-256 sidecar of the baseline zip.
- No merge into the operational release is performed or authorized; this is a prototype under independent-acceptance and owner-approval gates, LIVE/PILOT remain NO-GO.
