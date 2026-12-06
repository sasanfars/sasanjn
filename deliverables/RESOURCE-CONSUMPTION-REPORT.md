# RESOURCE-CONSUMPTION-REPORT
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1 · **Extension:** 1.0.0-msec-rc1
**Method:** every measurement runs in a FRESH Python subprocess with a throwaway state dir; numbers come from the OS (`/proc/self/statm`, `/proc/self/status` VmHWM, `time.process_time`) — not from claims. Raw JSON: `deliverables/evidence/multisec-resource-benchmark-20261206-060415.json`. Reproduce: `python3 -m multisec benchmark --counts 1,3,5 --jobs 24`.
**Environment:** Linux sandbox (container), Python 3.11.2, stdlib-only implementation. Mock-only; no provider calls.

## Headline: one lightweight runtime, five logical profiles

| Logical secretary profiles activated | 1 | 3 | 5 |
|---|---|---|---|
| **Peak RSS (VmHWM), whole process** | **19.36 MB** | **19.53 MB** | **19.64 MB** |
| Δ vs 1 profile | — | +0.18 MB | +0.29 MB |
| Bootstrap wall / CPU | 9.3 ms / 5.6 ms | 10.1 ms / 5.8 ms | 10.1 ms / 6.1 ms |
| RSS while idle (3 s, all depts activated) | 19.31 MB | 19.37 MB | 19.27 MB |
| Jobs executed (24 per activated dept) | 25 | 75 | 125 |
| Drain wall (shared bounded pool, max_workers=3) | 1.235 s | 1.221 s | 2.446 s |
| Throughput (jobs/s) | 20.2 | 61.4 | 51.1 |
| Total process CPU for the whole run | 0.088 s | 0.168 s | 0.232 s |
| CPU per job | 3.54 ms | 2.24 ms | 1.86 ms |
| SQLite connections opened (shared lifecycle) | 1 | 1 | 1 |
| Evidence rows written | 25 | 27 | 53 |
| Jobs failed | 0 | 0 | 0 |

**Reading the numbers**
- Going from one to five logical secretaries costs **+0.29 MB RSS** and roughly +0.15 s CPU for 100 extra synthetic jobs: the marginal cost of a secretary profile is a handful of rows and one behavior module — there is no per-secretary process, thread pool, connection or event loop.
- The shared connection lifecycle is real: **one SQLite connection** serves every department (the RC2.3 Store reuses a single connection under its lock; RC2.3 measured 5023 connections/5000 ops before that fix).
- 5-department throughput (51 j/s) sits below 3 departments (61 j/s) because the shared bounded pool (`max_workers=3`) serializes more work behind per-department caps — bounded concurrency behaving as designed, with zero failures.

## Governor behaviors exercised (mission §6)

| Behavior | Mechanism | Evidence |
|---|---|---|
| On-demand activation | departments start `inactive`; first mission activates them; quiet departments idle out after `idle_deactivate_seconds` | `test_idle_sweep_deactivates_inactive_departments`; dashboard shows `active/idle` states |
| Idle resource consumption | idle phase measured above: no growth over 3 s idle at any profile count | benchmark `idle` phase |
| Bounded concurrency | ONE shared ThreadPoolExecutor (default 3 workers) + per-dept caps | `test_bounded_concurrency_never_exceeds_pool` (max observed workers ≤ cap) |
| Queue backpressure | per-dept `queue_max_depth` (20 default); overflow refuses instead of growing | `test_backpressure_refuses_when_queue_full`; benchmark tops the cap up explicitly for throughput measurement (documented in code) |
| Model/tool usage limits | per-dept budgets; exhaustion → job `waiting-human` + owner notification (never a blind retry) | `test_budget_exhaustion_parks_job_waiting_human` |
| Shared connection lifecycle | single Store connection for all departments | benchmark `store_connections=1` |
| Emergency stop under load | latched gate refuses submits; running jobs parked with checkpoints; owner-only clear | `test_estop_refuses_all_writes_until_owner_clears`, `test_estop_preserves_running_jobs_and_resumes` |

## Security/durability trade-off statement

Nothing above was achieved by weakening security or durability: WAL + `synchronous=FULL` remained on in every measurement; the audit chain is hash-verified in the same runs; the fail-closed permission core and artifact locks are active during the benchmark jobs. The 3 s idle figures include the governor's idle sweep, which deactivates quiet departments (`active → idle`) without dropping their durable state.

## Baseline context

The extension adds ~0.3 MB RSS on top of a Python interpreter that itself idles around 19 MB with the RC2.3 modules loaded. For comparison, five independent runtime processes (the rejected design) would have cost ≥ 5 × interpreter baseline plus five databases and five scheduler loops. The evidence supports the single-runtime decision in MULTI-SECRETARY-ARCHITECTURE.md §1.
