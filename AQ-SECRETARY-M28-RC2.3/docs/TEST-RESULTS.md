# Test results — M28 RC1 (Linux, isolated mock validation)

Environment: Debian 12, Python 3.11, 2 vCPU / 3.8 GiB. Framework: stdlib `unittest`.
Raw logs (in the release ZIP under `logs/`):

| Log | Result |
|---|---|
| `phase4-tests-system-python.log` | **108 / 108 OK** (Agent-Memory imported via FastMCP shim) |
| `phase4-tests-venv-mcp.log` | **108 / 108 OK** (real `mcp` 1.30.0) |
| `phase4-tests-no-components.log` | 108 run, 86 OK + **22 skipped** (integration tests need the extracted components) |
| `phase4-components-integrity.log` | 845 / 845 recovered files unchanged; 5 / 5 input ZIP SHA-256 match |
| `phase0-baseline.log` | Recovered component baselines (Phase 0): OpenCode P1 15/15, Scanner+executor 18/18, Router budget 6/6, Router health 8/8, AM v14 6/6, QA Adapter 17/18 (T09 Windows-only); Router integrated + AM restore BLOCKED (MI-01, MI-07) |
| `windows` | **PENDING** (B-01) |

## Coverage by suite (positive / negative)

| Suite | Tests | Positive | Negative (attack / misuse / failure) |
|---|---|---|---|
| Secrets, injection | 3 | detection, clean text | — |
| Config fail-closed | 5 | example config loads; `state/` prefix follows `state_dir` | credential key, credential value, bad port |
| Permissions | 8 | operator, agent limited, system narrow, shipped file valid | unknown action, unknown agent, missing profile, wildcard for non-operator, invalid profile |
| Protected paths | 4 | unprotected path | Option-E, Mission-Runner, Hyper-V, .ssh, .git; case/separator tricks; absolute prefix boundary |
| Audit + registry | 6 | evidence-backed status upgrade | audit tamper (offline + restart alert), reserved ids, seed never "connected", agent cannot set status, upgrade without evidence |
| Approvals | 6 | approve + consume | replay, wrong action, pending/denied consume, agent/system/unknown decide, double decision, secret redaction |
| Missions | 11 | full lifecycle with independent acceptance; unobservable + resume; waiting-human → PET | completion ≠ acceptance, assignee self-accept, reviewer impersonation, worker without permission, fake evidence, non-assignee progress, invalid transitions/ids, duplicates, agent create, version conflict |
| Archive | 12 | store/identify/classify, dedupe/versions, idempotent re-ingest, completion detection, outbox packages | overwrite attempt, exe / double-ext / empty / secret, zip traversal / symlink / corrupt, symlink in inbox (not followed), protected path, prompt injection |
| Transfers | 8 | approval → upload → readback verified, idempotent request, retry/backoff, manual readback, crash recovery | denied (no upload), corrupt upload, local tamper, manual md5 mismatch |
| PET | 5 | priority, sticky/decay, replaceable theme, sound off | unknown event; theme with remote/absolute/traversal file, out-of-range tone, exec type, missing state |
| Browser | 7 | export to inbox (untrusted header), CAPTCHA escalation, key file 0600 | disabled default, bad key, bad origin, unknown kind, ref traversal, rate limit, non-user export; template OFF + no click/solve/eval |
| QA Adapter (real QA06) | 11 | 6 demo verdicts, approved real adapter run → PASS-VERIFIED, independent result, release gate, PBT import | fabricated claim, shipped tamper fixture, fresh tamper → critical, **re-sealed forgery** with `claims_trusted`, missing seal, unpermitted importer, wrong reviewer, unverified run ref, exec disabled default, unapproved exec, approval replay, bad run id, unknown PBT tool |
| Agent-Memory (real V1.4 copy) | 6 | adapter loads, lifecycle mirror, verified evidence vs claim separated, outbox replay, classifier reuse | conflicting AM mission not overwritten + divergence reported; invalid sha refused |
| OpenCode P1 (real lab copy) | 4 | idempotent UUIDv4 allocator, approved real `lab.py enqueue` | out-of-scope operation/classification, exec disabled default, unapproved exec, replay |
| Router view | 1 | read-only view, radar reported unavailable, advice labelled unverified | DB bytes unchanged |
| HTTP server + UI | 11 | all read endpoints, mission and approval flows, UI with CSP, browser CORS | no/wrong token, bad Host, path traversal ×3, inline script, bad JSON, body > 2 MB, agent impersonation, unknown endpoint, bad origin/pairing, preflight on API |

## Defects found and fixed during Phase 4 (by these tests / review)

| # | Defect | Fix |
|---|---|---|
| D1 | `system` principal had no profile → CAPTCHA escalation and the unobservable sweep silently failed closed | Reserved `system` profile (`mission.human/start/fail` only); reserved ids cannot be registered |
| D2 | Agent-Memory mirror stopped after assignment: AM `register_mission` returns CONFLICT when the agent changes | Look up first; register only if missing; refuse only when the AM title differs; never rewrite AM |
| D3 | Evidence trusted a caller-supplied `computed_by_secretary` flag | Evidence must exist as a stored archive item |
| D4 | A reviewer-capable agent could accept naming a different reviewer | Agents accept only as themselves |
| D5 | Archive/transfer dirs ignored a custom `state_dir` | `state/` prefix resolves inside `state_dir` |
| D6 | CSP `frame-ancestors *` hard-coded | Configurable, default `'self'` (preview only uses `*`) |
| D7 | Theme sound files allowed absolute paths | Rejected (relative local only) |
| D8 | Route plan listed the manual relay twice | Deduplicated |
| D9 | `--print-token` CLI flag could leak the token into logs | Removed |
