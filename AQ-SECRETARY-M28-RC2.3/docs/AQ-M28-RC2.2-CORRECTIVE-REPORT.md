# AQ-SECRETARY M28 — RC2.2 corrective report (0.29.0-rc2.2)

Mission: AQ-M28-ARENA-RC22-MODULAR-EVOLUTION-20261205-V1, Deliverable A. Scope: **corrective only.**
RC2.2 adds no features and no new architecture; experimental work is in Deliverable B only. All checks
were run by Arena in an isolated Linux sandbox (Debian 12, Python 3.11.2), offline and mock-first.
**The three reviews below are Arena engineering passes, not external audits.** Windows behaviour has
**not** been executed here. RC2.2 remains subject to independent Windows acceptance by OpenCode.

## 1. Inputs and preservation

| Item | Check | Result |
|---|---|---|
| OpenCode targeted evidence `AQ-M28-RC21-TARGETED-DEFECT-EVIDENCE-V1.zip` | sha256 `1c286b8593e52285ac84d8f5c40c9c3e486ecc2bd6a0864cd93adcf6871abfa8` equals the Drive manifest | PASS |
| Same package | Extracted 287/287 files; its own `verify_targeted_package.py` | PASS |
| `pristine/` in that package | equals Arena's `release-rc2.1` (66/66) | PASS |
| `candidate/` in that package | differs from RC2.1 only in the 2 favicon files | PASS |
| RC1 / RC2 / RC2.1 source trees | sha256 baselines 56/56, 96/96, 123/123, unchanged after all RC2.2 work | PASS |
| AQ-CORE-LOCK-001 / Option E | protected integrated core not modified; no provider calls, credentials, host or browser configuration, Hyper-V, or deployment | held |
| Agent-Memory fixtures | OpenCode reproduction copy `3a3ac798…1912` used for before/after (identical inputs). M28 component copy `40fcb03d…b841` matches its manifest and is untouched | PASS |

## 2. Defects corrected

### D1 — OC-RC2-001 Durable Agent-Memory replay (S2)

| Field | Content |
|---|---|
| Source | `aqsec/memory.py` `AgentMemory.replay_outbox`; `aqsec/app.py` `_startup`, `tick` |
| Why it failed | Every replay exception became the terminal state `failed`, and replay only selects `pending`, so one transient error (a real `BEGIN EXCLUSIVE` → `sqlite3.OperationalError: database is locked`) stranded the operation forever. Replay also ran only at start-up. |
| Missing invariant | A transient failure is never terminal. Retry state is persistent, bounded and survives restart. Only deterministic errors are dead letters, and they stay visible and requeueable. Replay never raises, applies a row at most once per pass, and the Agent-Memory effect is idempotent. |
| Fix | Transient error → row stays `pending`. Attempts and next time are kept in the **additive** table `memory_outbox_retry` (5 s doubling, 900 s cap; `schema_version` stays 2). Permanent errors (`ValueError`, `TypeError`, `KeyError`, `AttributeError`, `IntegrityError`, JSON/Unicode decode) → `failed` with `permanent:<Cls>`, owner notification, audited requeue (`POST /api/memory/outbox/requeue`). Unknown or private operation names are refused. Replay runs at start-up (forced) and from `tick` when due. Single-flight lock. Rows RC2/RC2.1 stranded are requeued once at start-up (`memory_outbox_stranded`, recovery event). After Review 2/3: clock-skew guard, stop-on-first-transient, component gate, tick limit of 200 rows. |
| Idempotency (verified in AM V1.4 source) | `save_memory` / `register_asset` / `register_mission` / `register_asset_version` return `ALREADY_EXISTS`. `update_mission` is `UPDATE … SET`. Delivery is at-least-once; the effect is idempotent (a hard-crash test proves no duplicate). |
| Neighbours / pattern search | `gateway.py:165` (`failed` at 5 attempts: bounded and terminal by design, for a notification gateway, so not changed). `ops.py:397–410` (`failed` at `max_attempts`; restart requeue exists, so not changed). `browserctl` step failures are reported per step (not changed). No other place maps all exceptions to terminal. |

### D2 — OC-RC2-002 / W-09 Windows key-file ACL remediation (S2)

| Field | Content |
|---|---|
| Source | `aqsec/security.py` `key_privacy_remediation`, `key_file_exposure`; `aqsec/cli.py`; `docs/WINDOWS-INSTALL.md` |
| Why it failed | RC2.1 printed `icacls <state> /inheritance:r /grant:r … /T`. With `/T`, `/inheritance:r` also strips the ACEs each existing child had inherited. The `(OI)(CI)` grants on the directory do not repopulate protected children, so files end up with `D:PAI` (an empty DACL) and the database cannot be opened. Exit code 0 hid the failure. The detector also did not flag an empty DACL. |
| Missing invariant | Change only the state directory. Make children inherit from it. Verify effective access (private **and** openable) before rotating keys. Keep a reversible backup. Never touch global or unrelated directories. Never grant broad groups. |
| Fix | The Secretary never executes ACL changes. `aqsec keys acl-plan` prints an argv-exact plan: `/save` backups; state dir `/inheritance:r /grant:r *SID:(OI)(CI)F` (user SID + SYSTEM + Administrators) **without `/T`**; children `/reset /T`; then `aqsec keys check` (key files private, readable, well-formed; DB opens rw and `quick_check` = ok; exit 0/5); key rotation; `/restore` rollback. The SID comes from `whoami /user /fo csv` (independent of the display language). Scope guards refuse drive roots, system, Users, whole or shared profiles, UNC and device namespaces, `.`/`..`, missing `secretary.sqlite3`, and broad or malformed SIDs. `empty-dacl(no-account-can-open)` is detected. An unopenable DB gives an exit-4 diagnosis instead of a traceback. |
| Neighbours | `server.ensure_operator_token`, `browser.py:40`, `remote.py:80` are create-if-missing key writers; this led to ARENA-RC2-004. |
| Windows status | **Not executed.** Pure logic is unit-tested on Linux. OpenCode must run the plan on a disposable broad-ACL copy (see the checklist). |

### D3 — OC-RC2-003 / ARENA-RC2-001 Corrupt object in the local mock uploader (S2)

| Field | Content |
|---|---|
| Source | `aqsec/archive.py` `MockDriveUploader.upload`, `ManualUploader.upload`, `Transfers._attempt`; `aqsec/recovery.py` readback |
| Why it failed | `upload()` skipped the write when the deterministic target **existed**, treating existence as integrity. A proven corrupt object was never rewritten; every retry read the same bad bytes, and after 5 attempts the transfer ended `failed`. |
| Missing invariant | An existing object is hashed. Identical → untouched (no duplicate). Different or non-regular → moved to quarantine (evidence kept) and replaced atomically, then read back. Corruption is never accepted silently. I/O errors are failed attempts, not crashes. |
| Fix | `place_verified()`: hash compare → `os.replace` into `<mock_remote_dir>-quarantine/` (never deleted) → temp file + atomic `os.replace` → readback (md5 + size + sha256). Audit entry `transfer.remote_replaced` + recovery event. Temp files are ignored by `find_by_sha256`. `Transfers.requeue` (audited, needs `transfer.request`; external routes need a **new** single-use approval; local-tamper and approval failures are not requeueable). Recovery readback also compares sha256. Completes the unimplemented clause of ARENA-RC2-001. |
| Neighbours | Vault `store` (`archive.py` ~213) already hashes and fails closed (correct for the authoritative store; unchanged). **Open neighbour NB-1 (S4, not fixed):** `archive._quarantine` (~310) skips the evidence copy if it exists, without verifying it. Impact is limited to a possibly stale quarantine evidence copy; the DB row and hashes are still recorded. Recorded for RC2.3, not fixed, to keep RC2.2 corrective. |
| Limits | Local mock only. **Not evidence for real Google Drive or GitHub uploads** (none are implemented or tested). |

### ARENA-RC2-004 — Empty `operator.token` makes the API fail open (S1, new)

Found while reviewing key writers for D2 (working ID ARENA-RC22-001 in the raw logs; renamed to fit the
register ID format). `write_exclusive` creates the file before writing it, so a crash or full disk at
first start leaves an empty token. Then `token == ""`, and `hmac.compare_digest("", "")` accepts a
request **without** a header. **Reproduced on RC2.1:** unauthenticated `GET /api/state` → **200**.
Fix: `serve` refuses (exit 3) if any key file is empty or truncated, or if the token is shorter than
32 characters. RC2.2 → refused (unit test + clean-room smoke).

### OC-RC2-004 — Favicon (S4), independent review

- **Patch:** OpenCode's 2-line patch, applied unchanged. Files are byte-identical to OpenCode's candidate.
- **Root cause:** confirmed. Neither page declares an icon, so the browser falls back to the unrouted
  `/favicon.ico`.
- **Verified here:** both pages declare a same-origin PNG icon, served 200 `image/png` and allowed by
  `img-src 'self'` (regression test + clean-room). The shipped UI smoke passes before and after
  (18 tabs, 0 problems).
- **Service worker:** network-first, so installed PWAs receive the change without a cache-name bump.
- **Not verified here:** the Edge `/favicon.ico` 404 does **not** reproduce in Linux headless Chromium,
  which makes no automatic favicon request. Edge retest is pending with OpenCode.
- **Residual:** a direct `/favicon.ico` request still returns 404, by design.

## 3. Root-cause matrix (defect → source → invariant → tests)

| Defect | Severity | Source file / function | Missing invariant | Before (RC2.1) | After (RC2.2) | Regression tests |
|---|---|---|---|---|---|---|
| OC-RC2-001 | S2 | memory.py `replay_outbox`; app.py `tick`/`_startup` | transient ≠ terminal; persistent bounded retry | OC harness 2 FAIL | OC harness PASS | `DurableMemoryReplay` (14) |
| OC-RC2-002 / W-09 | S2 | security.py `key_privacy_remediation`, `key_file_exposure`; cli.py | parent-only change + inherit + verify + rollback | not reproducible on Linux | plan / guards / SDDL tested; **Windows pending** | `WindowsAclRemediation` (8) |
| OC-RC2-003 / ARENA-RC2-001 | S2 | archive.py `MockDriveUploader.upload`, `_attempt` | existence ≠ integrity; quarantine + atomic replace | OC harness FAIL | OC harness PASS | `CorruptRemoteRecovery` (10) |
| ARENA-RC2-004 | S1 | server.py `serve` / `ensure_operator_token` | never serve with an empty secret | unauthenticated 200 | refused, exit 3 | `EmptyKeyFailClosed` (3) |
| OC-RC2-004 | S4 | ui/index.html, ui/mobile/index.html | explicit icon | Edge 404 (OpenCode) | icon served; Edge pending | `Rc22Routes` icon test |
| R2-F1 | S3 | archive.py `_attempt` | I/O error = failed attempt (pre-existing in RC2.1) | crash, row `in-progress` | `retry` | `test_io_error_during_object_write…` |
| R2-F2 / R2-F3 | S2 | security.py `windows_acl_plan`, `acl_plan_refusal` | no broad SIDs, no traversal, UNC or device paths | n/a (new code) | refused | `test_plan_refuses_unsafe_scopes…` |
| R2-F4 | S3 | memory.py `replay_outbox`, `due` | clock skew cannot starve retries | n/a (new code) | due | `test_clock_stepped_back…` |
| R3-F1 | S2 | memory.py `replay_outbox`; app.py `tick` | bounded Secretary-lock hold under component outage | n/a (new code) | 5,000 rows: 8.7 s → 0.015 s | `test_pass_stops_at_first_transient…`, `test_tick_replay_is_bounded…` |

## 4. Reproduction before / after (raw logs under `docs/test-logs/rc2.2/`)

| Run | RC2.1 | RC2.2 |
|---|---|---|
| OpenCode harness (ported; `DurableMemoryRequirements`, `IndependentArenaRecovery`, `RealFastMCP`; real FastMCP `mcp==1.30.0`; OC AM fixture) | 8 run, **3 FAIL** (transient replay, corrupt remote, real DB lock) | **8/8 OK** |
| New regression file `tests/test_rc22_corrective.py` | 39 run: 35 fail/error; 4 pass (3 invariant guards RC2.1 already held + findings-file import) | **39/39 OK** |
| Full suite | 229 (RC2.1 baseline) | **268 run, 0 fail, 3 skipped** (Playwright env-gated) |

## 5. Triple review (Arena engineering passes, recorded separately)

**Review 1: implementation.** Line-by-line review of the rc2.1→rc2.2 code diff (`aqsec/` 994 unified-diff lines,
`tests/` 741; changed lines per file: memory.py ±240, security.py ±161, archive.py ±119, cli.py ±78, server.py ±21, app.py ±13,
store.py ±9, recovery.py ±4), plus suite runs.
- Real defect found and fixed in my own D1 code: `retry_delay` overflow (`2**n` → float) for very large
  attempt counts; the exponent is now clamped.
- Test-side corrections: AM call counts (one mirror = register + update) and the route payload shape.
- Test-change register: `test_archive_transfers.test_corrupt_upload_detected_by_readback` changed
  `corrupt_next` 1 → 99. A one-shot corruption is now repaired by design; the invariant "corruption is
  never accepted" is kept with persistent corruption.

**Review 2: adversarial** (`docs/test-logs/rc2.2/review2/`, 17 cases). Inputs differ from Review 1:
- the real Agent-Memory V1.4 module;
- a lock held by a separate OS process;
- `os._exit` between apply and commit;
- clock stepped back one day;
- a directory squatting the object path;
- empty and 3 MB corrupt objects;
- an interrupted final rename;
- a read-only destination;
- traversal, UNC and device paths;
- broad and injected SIDs;
- Persian and space paths;
- 3,000 SDDL fuzz strings;
- whitespace and BOM tokens.

Results:
- **Run 1:** 4 code defects (R2-F1..F4, all fixed with shipped regression tests) and 2 harness errors
  (locks shorter than AM's `timeout=10`).
- **Run 3:** 17/17 after the fixes. **Run 4:** 17/17 after the R3 fix.
- **Against RC2.1** (classification only): the read-only destination and directory-squatting cases
  crash RC2.1 too (pre-existing); the crash-injection case is not applicable to RC2.1 (no `_record`).

**Review 3: clean environment** (`docs/test-logs/rc2.2/review3/`).
- **Archive:** zip test OK; inner `SHA256SUMS.txt` all OK; no state, key or DB files, private keys,
  tokens or symlinks in the archive.
- **Suite from the extract** (`env -i`, system Python, stdlib only):
  - no components: 268 OK / 26 skipped (component tests);
  - with components: 268 OK / 4 skipped (3 Playwright env-gated + RC1 migration needs the frozen RC1
    tree beside the package).
- **CLI/HTTP smoke:** 14/14 (version, init private keys, `keys check`, health, acl-plan refusal on a
  POSIX path, 401/200 token, outbox route, icons, empty-token refusal exit 3).
- **Cross-version state:** RC2.1 creates state with stranded rows → RC2.2 upgrade (2 requeued,
  1 relabelled, `schema_version` stays 2, audit chain ok) → **rollback** RC2.1
  init/health/verify-audit/tick OK → re-upgrade idempotent. 10/10.
- **Finding R3-F1** (fixed): tick replay could hold the Secretary lock for N × the AM timeout during an
  outage.
- **Evidence preservation:** RC1/RC2/RC2.1 trees and the OpenCode input unchanged.

## 6. Compatibility matrix

| Area | RC2.2 effect | Evidence |
|---|---|---|
| AQ-PET / PWA / native notifications | only the icon link added; SW unchanged (network-first) | UI smoke 18 tabs, 0 problems; PWA tests in suite |
| Inbox / Data Router / Archive Manager | vault semantics unchanged; mock and manual uploaders verify existing objects | suite + D3 tests |
| Agent-Memory V1.4 | no AM change; same tool calls; idempotent replay | OC harness (real FastMCP) 8/8; R2 real-AM cases |
| Model Radar / Router, QA Adapter V1 | untouched | suite (with components) |
| Database | one additive table; `schema_version` 2; RC2.1 opens RC2.2 state | R3 rollback 10/10 |
| API | additive: `GET /api/memory/outbox`, `POST /api/memory/outbox/requeue`, `POST /api/transfers/{id}/requeue` (token required; no stored arguments exposed) | route tests |
| CLI | additive `keys check`, `keys acl-plan`; new exit codes 4 (DB unopenable), 5 (keys check not ok) | clean-room smoke |
| No duplicate authoritative store | retry state lives in the Secretary DB next to `memory_outbox` | design |

## 7. Resources (Linux, measured)

| Metric | RC2.1 | RC2.2 |
|---|---|---|
| Idle RSS of `serve` after 20 s | 26.6 MB | 26.6 MB |
| Package (zip) | 577,937 B / 124 entries | ~0.6 MB / 128+ entries (final in the delivery manifest) |
| 5,000 pending rows, component locked: one replay pass | n/a | 0.015 s (1 attempted, 4,999 deferred) |
| 5,000 pending rows, forced start-up recovery | n/a | 8.3 s (tick passes capped at 200 rows) |

## 8. Skipped-test register

| Test(s) | Where skipped | Reason | Disposition |
|---|---|---|---|
| `test_archive_transfers…test_symlink_in_inbox_quarantined_without_following` | OpenCode Windows | symlink creation needs privilege | runs on Linux (PASS); Windows: run elevated or with Developer Mode |
| 4 × `test_integration_components.OpenCodeIntegration` (`allocator_idempotent_uuid4`, `exec_disabled_by_default`, `real_lab_enqueue_with_approval`, `scope_limits`) | OpenCode Windows | protected P1 OpenCode bridge component not present there | run here with components (PASS); unchanged by RC2.2 |
| 3 × `test_rc21_reconciliation.KeyPrivacy` (`cli_init_reports_and_serve_exits_3`, `fresh_keys_are_private_posix`, `serve_refuses_exposed_key`) | Windows by design | POSIX-mode semantics | PASS on Linux; Windows covered by SDDL tests + checklist §3 |
| 3 × `test_rc2_playwright_real` | Arena Linux | `AQ_PLAYWRIGHT_MCP` not set | real browser covered by the UI smoke (Chromium); OpenCode runs them on Edge |
| `test_rc2_migration…rc1_state_opens_in_rc2` | Arena clean-room only | frozen RC1 tree not beside the extract | PASS in the workspace run |
| `test_unopenable_database…` | would skip as root / on Windows | file modes | PASS here (non-root) |

## 9. Residual risks and open items

1. **Windows not executed.** OC-RC2-002 needs OpenCode to run the ACL plan and `keys check` on a
   disposable copy (checklist §3). Until then OC-RC2-002 and W-09 remain fix-proposed.
2. Favicon Edge symptom: pending OpenCode Edge retest.
3. NB-1 `_quarantine` evidence copy is not verified (S4, open).
4. While Agent-Memory is locked, a **live** mirror call can block up to 10 s (AM `timeout=10`) while
   holding the Secretary lock. That is latency, not data loss; replay is now bounded (R3-F1).
5. At-least-once delivery: re-apply after a crash adds an AM audit row (no data duplicate).
6. Transfer requeue requests the new approval before its state update; if the update loses a race, an
   unused approval remains (visible; it expires or can be denied).
7. A direct `/favicon.ico` request still returns 404.
8. Mock-uploader results are not evidence for real Drive or GitHub.
9. Raw logs under `docs/test-logs/` (21 files, some inherited unchanged from RC2.1) contain absolute
   Arena sandbox paths (`/home/user/...`, `/tmp/m28/...`) in tracebacks and commands. They are kept
   byte-faithful as raw evidence instead of being edited. They contain no secrets, tokens or key
   material (Review 3 scan).

## 10. GO / NO-GO

| Decision | Status |
|---|---|
| RC2.2 package for **independent Windows acceptance** (OpenCode) | **GO** |
| RC2.2 Windows acceptance | **PENDING** (OpenCode's job) |
| F-01 LIVE, PILOT, Integrated Core LIVE | **NO-GO** (unchanged) |
| Defects to `fix-verified` | **only after** a non-reporter verifier; Windows items only after OpenCode's run |
