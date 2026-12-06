# EXISTING-CAPABILITY-MATRIX
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1 · **Executor:** Arena · **Mode:** Isolated / Offline / Mock-Only
**Baseline inspected:** AQ-SECRETARY-M28-RC2.3 (zip SHA-256 `478d3917…a79b` — verified on download; vendored byte-identical at `AQ-SECRETARY-M28-RC2.3/`)
**Baseline regression proof:** 346/346 RC2.3 unit tests OK (28 skipped: Playwright-only) in this sandbox (Python 3.11.2, Linux), before any extension work.

Labels (strongest evidence wins):
- **IMPLEMENTED** — already supported by verified RC2.3 code, exercised by its test suite here.
- **CONFIGURATION REQUIRED** — implemented; needs a config/profile entry only (preferred over new code).
- **EXTENSION REQUIRED** — not present in RC2.3; delivered as the additive `multisec/` layer (no RC2.3 source modified).
- **BLOCKED** — intentionally not possible in this mode (policy or missing input; reason given).
- **NOT VERIFIED** — implemented but not exercised in this environment (Windows-only paths, physical devices).

## A. Requirement → existing RC2.3 module reconciliation

| # | Requirement (mission §3/§4) | RC2.3 module | Classification | Evidence / disposition |
|---|---|---|---|---|
| 1 | Agent registry with status ladder, evidence-gated "connected" | `aqsec/registry.py` (A) | IMPLEMENTED | Reused directly on the extension store; 6 agents seeded via `multisec_config/agents.seed.json`; seeds are claims (`verified=0`) |
| 2 | Mission lifecycle created→…→independently-accepted | `aqsec/missions.py` (E) | IMPLEMENTED | RC2.3 module intact; extension uses its own departmental mission projection (`ms_missions`) for §8 and keeps RC2.3 semantics for escalation states |
| 3 | Durable persistent state (restart recovery) | `aqsec/store.py` Store (WAL, synchronous=FULL, BEGIN IMMEDIATE) | IMPLEMENTED | Extension re-uses the verified Store class on its own DB file; restart-recovery test passes (`test_restart_requeues_inflight_without_duplicate_evidence`) |
| 4 | Agent Memory adapter (claims vs verified evidence, durable outbox) | `aqsec/memory.py` (D) | IMPLEMENTED (baseline) / NOT VERIFIED live | Component unchanged; extension does NOT write to live Agent-Memory (no authorization); mock-only operation |
| 5 | Model Router read-only view | `aqsec/intel.py` RouterView | IMPLEMENTED (baseline) / BLOCKED input | Model-Radar DB is a known missing input (B-04/MI-01) → RADAR_UNAVAILABLE; extension's SEC-01 therefore uses synthetic evaluations |
| 6 | Model Radar (ranking) | — | BLOCKED (missing input MI-01, unchanged) | SEC-01 ranking uses deterministic synthetic scores, labelled `unverified-model-output` |
| 7 | Archive Manager (intake, SHA-256, dedupe, quarantine) | `aqsec/archive.py` (C) | IMPLEMENTED (baseline) | Untouched; extension writes its own evidence ledger (`ms_evidence`) for §8 artifacts |
| 8 | QA Adapter coordination | `aqsec/qa.py` (H) | IMPLEMENTED (baseline) / CONFIGURATION REQUIRED for real use | `allow_adapter_exec=false` (mock); SEC-02 coordinates via RC2.3 `DefectRegister` reused unchanged |
| 9 | MCP (Playwright) browser controller | `aqsec/browserctl.py` (K) | IMPLEMENTED (baseline TESTED-REAL) / NOT USED here | Extension makes no browser automation calls (mission restriction); module remains available in RC2.3 |
| 10 | AQ-PET notifications + PET state | `aqsec/pet.py`, `aqsec/gateway.py` (P) | IMPLEMENTED (baseline) | Extension surfaces approvals/escalations through the same `Notifications` + message bus; gateway transports stay local/log/mock |
| 11 | Ops engine (idempotent queue, leases, retries, resource gates) | `aqsec/ops.py` (O) | IMPLEMENTED (baseline) / EXTENSION REQUIRED for multi-department | RC2.3 ops governs one queue; the extension adds per-department queues, budgets and activation (see B) |
| 12 | API pool readiness (capabilities, budgets, circuit breaker) | `aqsec/apipool.py` (R) | IMPLEMENTED (baseline) / CONFIGURATION REQUIRED | `api_pool.file` present; SEC-01 consumes the pool *view* semantics in mock mode; no real provider calls |
| 13 | Dashboard (local token-protected API+UI) | `aqsec/server.py`, `ui/` (J) | IMPLEMENTED (baseline) / EXTENSION REQUIRED for 5-secretary view | Delivered as a companion server `multisec/server.py` (RC2.3 server.py untouched) reusing the RC2.3 design system |
| 14 | Windows ACL / key privacy | `aqsec/security.py`, `aqsec/winacl.py` | NOT VERIFIED (known open gap) | Existing Windows acceptance gaps remain OPEN as mandated (§11); Linux sandbox only |
| 15 | Fail-closed permissions + approvals + hash-chained audit | `aqsec/security.py` (I) | IMPLEMENTED | Extension re-uses `audit_append/audit_verify` chain and `Approvals` unchanged |
| 16 | Remote/mobile control | `aqsec/remote.py`, `ui/mobile/` (N/M) | IMPLEMENTED (baseline) / NOT VERIFIED here | Out of §8 scope; unchanged |

## B. Multi-secretary requirements → delivered disposition

| # | Requirement (mission §4/§5/§6/§7) | Classification | Where delivered |
|---|---|---|---|
| B1 | Unique secretary identities (SEC-00…04) | EXTENSION REQUIRED (delivered) | `multisec/profiles.py` + `ms_secretaries` table; principals `sec-00…sec-04`, fail-closed validation |
| B2 | Scoped permissions enforced by implementation | EXTENSION REQUIRED (delivered) | `multisec/permissions.py` (deny-by-default, dept-scoped actions, coordinator actions SEC-00-only); tests `test_multisec_isolation.py` |
| B3 | Separate mission queues / equivalent isolation | EXTENSION REQUIRED (delivered) | Department column + per-dept lease caps in `multisec/queues.py` (`ms_missions`/`ms_jobs`), namespace rule `AQ-SECxx-*` |
| B4 | Shared authorized knowledge | EXTENSION REQUIRED (delivered) | `ms_knowledge` — owner-approved entries readable by all; proposals need consumed owner approval (`test_knowledge_registration_is_owner_approved`) |
| B5 | Private departmental memory | EXTENSION REQUIRED (delivered) | `ms_dept_memory` — dept-filtered by construction (`test_private_memory_is_department_scoped`) |
| B6 | Shared agent registry | CONFIGURATION REQUIRED + reuse | RC2.3 `agents` table reused inside the extension store; seed file `multisec_config/agents.seed.json` |
| B7 | Mission ownership | EXTENSION REQUIRED (delivered) | `ms_artifact_locks` write-lock registry (profile-seeded) + `ms_conflicts` |
| B8 | Resource and budget allocation | EXTENSION REQUIRED (delivered) | `multisec/resources.py` Governor: per-dept model/tool budgets, exhaustion → waiting-human |
| B9 | Conflict and duplicate prevention | EXTENSION REQUIRED (delivered) | UNIQUE(idem_key), artifact claim conflicts recorded + escalated (`test_duplicate_mission_refused_by_idem_key`, `test_claim_conflict_records_and_escalates`) |
| B10 | Cross-secretary communication | EXTENSION REQUIRED (delivered) | `multisec/bus.py` — communication matrix from profiles, escalations to SEC-00 only |
| B11 | Persistent checkpoints | EXTENSION REQUIRED (delivered) | `ms_jobs.checkpoint` (dev.build writes pre/post step checkpoints); survive restart (`test_restart_requeues_inflight…`) |
| B12 | Central owner dashboard | EXTENSION REQUIRED (delivered) | `multisec/server.py` + `multisec/dashboard/` on RC2.3 design tokens; token-gated; E-STOP; SIMULATED labels |
| B13 | On-demand secretary activation / idle-out | EXTENSION REQUIRED (delivered) | Governor `seed_secretaries/touch/idle_sweep` (`test_idle_sweep_deactivates_inactive_departments`) |
| B14 | Bounded concurrency + shared connection lifecycle | EXTENSION REQUIRED (delivered) | ONE shared ThreadPoolExecutor (max_workers) + ONE Store connection for all depts (`test_bounded_concurrency_never_exceeds_pool`; benchmark `store_connections=1`) |
| B15 | Queue backpressure | EXTENSION REQUIRED (delivered) | Per-dept queue_max_depth → refuse submit (`test_backpressure_refuses_when_queue_full`) |
| B16 | Safe handling of model/tool limits | EXTENSION REQUIRED (delivered) | Budget gate → job `waiting-human` + owner notification (`test_budget_exhaustion_parks_job_waiting_human`) |
| B17 | Support existing & future agents, none assumed connected | CONFIGURATION REQUIRED | Seed statuses: manual-only/registered/unverified/blocked; all channels mock/manual |
| B18 | Mock / manual channels only | IMPLEMENTED (by construction) | No channel outside mock/manual is configured; no credentials anywhere |
| B19 | One lightweight runtime for all five profiles | EXTENSION REQUIRED (delivered) | `multisec/kernel.py` — single process, single DB; measured 19.4→19.6 MB RSS for 1→5 profiles |
| B20 | Emergency stop (global, latched, owner-clear) | EXTENSION REQUIRED (delivered) | Governor estop: refuses writes, parks running jobs w/ checkpoint, owner-only clear (`test_estop_refuses_all_writes_until_owner_clears`) |

## C. Deliberately NOT done (restrictions honored)

| Item | Status | Reason |
|---|---|---|
| Real provider/API calls by the prototype | BLOCKED (policy) | Mission §11; SEC-01 works on synthetic results only |
| Connection to live Agent-Memory / Model-Router DBs | BLOCKED (policy) | `components.*_agent_memory_dir` stays empty; no authorization granted |
| Commercial release authorization | BLOCKED (policy) | `product.release.authorize` is operator-only; SEC-02 can only reach `pending-owner-acceptance` / `no-go` |
| Windows ACL acceptance | NOT VERIFIED (open) | No Windows executor in this session (B-01, unchanged) |
| Five independent heavy runtimes | REJECTED by design | Evidence shows one runtime + five profiles is sufficient (see RESOURCE-CONSUMPTION-REPORT) |
| Protected core modifications / Agent-Memory source changes | NOT DONE | RC2.3 vendored byte-identical; enforced by `test_vendored_aqsec_matches_baseline_zip` |

**Conclusion:** the RC2.3 baseline already supplies the durable store, registry, approvals, audit chain, notifications, intel-mock and ops semantics. The multi-secretary capability gap is a coordination layer, delivered as an additive, separately-versioned package (`multisec/` 1.0.0-msec-rc1) with **zero changes** to the RC2.3 sources.
