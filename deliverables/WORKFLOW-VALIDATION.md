# WORKFLOW-VALIDATION
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1 · **Mode:** Isolated / Offline / Mock-Only
**How to reproduce:** `python3 -m multisec demo --evidence deliverables/evidence` (Python ≥ 3.10, stdlib only)
**Raw evidence:** `deliverables/evidence/multisec-demo-*.json` + `multisec-demo-*.log` (machine-checkable, SHA-256 in DELIVERY-MANIFEST)

## Result: 16/16 checks PASSED (all mock-only, synthetic)

Latest run in this delivery: `multisec-demo-20261206-060434.json` — `all_passed: true`, duration ≈ 0.66 s, audit chain verified (30 entries at run end), 7 evidence rows.

## Concurrent workflow demonstrated (mission §8)

| Step | What ran | Result observed |
|---|---|---|
| Concurrent submission | SEC-01, SEC-02, SEC-03, SEC-04 submitted four department missions back-to-back through ONE shared bounded pool (`max_workers=3`) | 4 missions submitted in ~6 ms; routed to `api-intelligence`, `commercial-product`, `product-development`, `knowledge-innovation` |
| SEC-01 | `AQ-SEC01-APIEVAL-001` — synthetic capability evaluation of 3 mock providers | deterministic ranking (`mock-beta` 0.88 → recommended), rows in `ms_evaluations` labelled `unverified-model-output`; recommendation `AQ-SEC01-RECO-001` returns the top eval |
| SEC-02 | `AQ-SEC02-ACCEPT-001` — SpendGate synthetic acceptance with one synthetic S3 defect | defect `SG-MSEC-001` registered via RC2.3 DefectRegister; product `SpendGate` → `release_state=no-go` (never auto-authorized) |
| SEC-03 | `AQ-SEC03-DEV-001` — QUANTIX synthetic build, 3 steps | checkpoints written per step; agent picked from shared registry; evidence per step |
| SEC-04 | `AQ-SEC04-KNOW-001` — classification of synthetic research note | classified by the RC2.3 mock intel (label `unverified-model-output`), duplicate-hash check, private memory row, idea proposed |
| SEC-00 | coordination + `AQ-SEC00-REPORT-001` | consolidated report `REP-AQ-SEC00-REPORT-001` over missions, conflicts, budgets, products, evaluations, knowledge; escalations + owner notification for the open conflict |

## Verification checklist (mission §8 "Verify")

| # | Verify item | Check name in evidence | Result |
|---|---|---|---|
| 1 | Correct mission routing | `mission_routing` | PASS — 4/4 departments correct; namespace rule enforced (`AQ-SECxx-*`) |
| 2 | No duplicate assignments | `no-duplicate-assignments` | PASS — same idempotency key refused (`DuplicateMission`) |
| 3 | Permission isolation | `permission-isolation`, `cross-department-submit-refused` | PASS — SEC-03 cannot propose knowledge, SEC-02 cannot allocate resources, non-operator cannot clear E-STOP, foreign handler submission refused |
| 4 | Memory isolation | `memory-isolation` | PASS — SEC-04 private rows dept-scoped; cross-dept private read returns nothing |
| 5 | Shared resource coordination | `shared-resource-coordination` | PASS — all queues drained through the shared pool; `unfinished=0` |
| 6 | Restart recovery | `restart_recovery` | PASS — in-flight mission re-queued after fresh kernel start (attempts + checkpoint preserved) and completed |
| 7 | Evidence preservation | `evidence-preservation` | PASS — evidence rows with SHA-256 ≥ 6; hash-chained audit verifies (`audit.ok=true`) |
| 8 | Emergency stop | `emergency-stop` | PASS — submit refused while latched; secretary cannot clear; operator cleared; queued work resumed |
| 9 | No unauthorized cross-department access | `no-unauthorized-cross-department-access` | PASS — 4/4 principal×dept pairs denied |
| 10 | Write-conflict prevention | `write-conflict-prevented` | PASS — SEC-03 claim of `product:spendgate` (owned by SEC-02) blocked; conflict recorded + escalated |
| 11 | Owner approval for knowledge | `knowledge-owner-approval-gated`, `knowledge-registered-after-owner-approval` | PASS — proposal requires consumed owner approval; brainstorming without the flag registers nothing |
| 12 | Conflict escalation to owner | `conflict-escalated-to-owner` | PASS — SEC-00 requested a single-use owner approval; never self-decided |
| 13 | Model recommendation | `model-recommendation` | PASS — top-ranked synthetic evaluation returned for `summarize` |
| 14 | Consolidated reporting | `consolidated-report` | PASS — SEC-00 report row with SHA-256 evidence |
| 15 | Product release gating | (covered by `test_release_never_auto_authorized` regression) | PASS — `pending-owner-acceptance` / `no-go` only |
| 16 | Budget-safe handling | (covered by `test_budget_exhaustion_parks_job_waiting_human`) | PASS — exhaustion parks job `waiting-human`, owner notified |

## Regression tests (all green in this environment)

```
$ python3 -m unittest discover -s multisec_tests -t .
Ran 34 tests … OK
$ cd AQ-SECRETARY-M28-RC2.3 && python3 -m unittest discover -s tests
Ran 346 tests … OK (skipped=28)   ← RC2.3 baseline untouched and still passing
```

Test → verification mapping: routing/dedupe/namespace/backpressure (`test_multisec_routing.py`), isolation & knowledge approval & comm matrix (`test_multisec_isolation.py`), conflicts & release gating (`test_multisec_conflicts.py`), budgets/concurrency/idle/estop (`test_multisec_resources.py`), restart recovery/evidence/audit/baseline integrity (`test_multisec_recovery.py`), §8 end-to-end + dashboard auth (`test_multisec_demo_server.py`).

## Live dashboard observation

Companion server (`python3 -m multisec serve --host 0.0.0.0 --port 8739`, token-gated) ran the §8 workflow live: five secretaries `active`, six missions `completed` across all four departments + coordination, consolidated report `REP-AQ-SEC00-LIVE-001`, evidence count 5, audit OK, E-STOP button armed. Unauthenticated `/api/ms/*` → 401 (verified). All data labelled SIMULATED.
