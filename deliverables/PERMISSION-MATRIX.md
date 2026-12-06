# PERMISSION-MATRIX
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1
**Source of truth:** `multisec_config/SECRETARY-PROFILES.json` · **Enforcement:** `multisec/permissions.py` + `multisec/kernel.py` + `multisec/queues.py` (implementation, not model instructions)

## 1. Principals

| Principal | Identity | Profile enforcement |
|---|---|---|
| `operator` | the human owner (local token) | unrestricted; sole holder of approvals decisions, E-STOP clear, release authorization |
| `sec-00` | SEC-00 Chief Secretary | profile `coordination` |
| `sec-01` | SEC-01 API & Model Intelligence | profile `api-intelligence` |
| `sec-02` | SEC-02 Commercial Product | profile `commercial-product` |
| `sec-03` | SEC-03 Product Development | profile `product-development` |
| `sec-04` | SEC-04 Knowledge & Innovation | profile `knowledge-innovation` |
| *anything else* | unknown | **deny everything** (fail-closed) |

## 2. Action matrix (✓ granted, ✗ denied)

| Action | SEC-00 | SEC-01 | SEC-02 | SEC-03 | SEC-04 | operator |
|---|---|---|---|---|---|---|
| mission.create (own dept) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| mission.create (other dept) | ✗ | ✗ | ✗ | ✗ | ✗ | n/a¹ |
| mission.assign / complete / fail / escalate | ✓ | ✓ | ✓ | ✓ | ✓² | ✓ |
| mission.coordinate | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| mission.report / mission.human | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| api.evaluate / api.recommend | ✗ | ✓ | ✗ | ✗ | ✗ | ✓ |
| product.qa.coordinate / product.register | ✗ | ✗ | ✓ | ✗ | ✗ | ✓ |
| product.release.authorize | ✗ | ✗ | ✗ | ✗ | ✗ | **✓ owner-only** |
| dev.assign / dev.checkpoint | ✗ | ✗ | ✗ | ✓ | ✗ | ✓ |
| knowledge.propose | ✗ | ✗ | ✗ | ✗ | ✓ (owner=SEC-04) | ✓ |
| knowledge.read (shared, approved) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| knowledge.approve (registration) | ✗ | ✗ | ✗ | ✗ | ✗ | **✓ owner-only** |
| memory.write.private / memory.read.private (own dept) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| memory.* (other dept) | ✗ | ✗ | ✗ | ✗ | ✗ | n/a¹ |
| message.send (per comm matrix) | ✓ to all | ✓ SEC-00 | ✓ SEC-00, SEC-03 | ✓ SEC-00, SEC-02 | ✓ SEC-00 | ✓ |
| conflict.resolve / report.consolidate / resources.allocate | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| estop.raise | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| estop.clear | ✗ | ✗ | ✗ | ✗ | ✗ | **✓ owner-only** |
| handler kind ownership³ | report.consolidate, conflict.resolve, resource.allocate | api.evaluate, api.recommend | product.acceptance, product.register | dev.build | info.classify | n/a |
| mission namespace (`AQ-SECxx-…`) | AQ-SEC00-* | AQ-SEC01-* | AQ-SEC02-* | AQ-SEC03-* | AQ-SEC04-* | n/a |

¹ The API layer answers only with the operator token; per-mission department scoping is enforced at the kernel/principal layer, so "operator creates in another dept" does not exist as a path in the prototype.
² SEC-04 does not hold `mission.assign` by design (no engineering assignment duty).
³ Handler-kind ownership: submitting a handler that belongs to another secretary is refused (`ScopeViolation`) even with a correct namespace prefix.

## 3. Artifact write-lock registry (profile-seeded)

| Artifact key | Owning department | Foreign write attempt |
|---|---|---|
| `report:consolidated` | coordination (SEC-00) | blocked, conflict recorded |
| `resource:allocation` | coordination (SEC-00) | blocked |
| `conflict:register` | coordination (SEC-00) | blocked |
| `api:evaluations`, `api:recommendations`, `model:radar-view` | api-intelligence (SEC-01) | blocked |
| `product:spendgate`, `product:pyescrow-sdk` | commercial-product (SEC-02) | blocked (demonstrated in §8 demo: SEC-03 claim refused, conflict #1 escalated to owner) |
| `dev:quantix`, `dev:shorts-auto-editor`, `dev:music-ai-studio`, `dev:ai-team-builder`, `dev:ai-worker-hub`, `dev:roadmap` | product-development (SEC-03) | blocked |
| `knowledge:library` | knowledge-innovation (SEC-04) | blocked |

Unknown artifacts: first claim wins and is recorded as `source=runtime` ownership (SEC-00 can arbitrate via owner approval).

## 4. Approvals (single-use, owner-decided, self-approval impossible)

| Approval action | Requested by | Consumed by | Effect |
|---|---|---|---|
| `knowledge.register` | SEC-04 | operator | proposed knowledge entry becomes official shared knowledge |
| `conflict.resolve` | SEC-00 | operator | conflict moves `awaiting-owner` → decided |
| `product.release.authorize` | (owner-only path) | operator | release gate — **never granted automatically; SEC-02 cannot even request it** |
| `resource.allocate.change` | SEC-00 | operator | budget change beyond configured maxima |

Reused unchanged from RC2.3: `aqsec.approvals.Approvals` (decide/consume/status), `operator` principal, notification on request, hash-chained audit entries.

## 5. Denial semantics (fail-closed)

- Unknown principal, unknown action, unknown department → deny (no exceptions, no defaults).
- Every refusal is explicit: `PermissionDenied`, `ScopeViolation`, `UnknownPrincipal`, `ArtifactConflict`, `DuplicateMission`, `Backpressure`, `BudgetExceeded`, `KernelStopped`.
- Security-relevant denials and actions are written to the hash-chained audit; tampering is detectable (`test_audit_chain_detects_tampering`).
- Regression coverage: `multisec_tests/test_multisec_isolation.py`, `test_multisec_conflicts.py`, `test_multisec_routing.py`.
