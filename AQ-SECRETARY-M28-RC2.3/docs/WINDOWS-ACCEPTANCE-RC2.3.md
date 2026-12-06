# RC2.3 Windows acceptance checklist (for the independent Windows executor)

Package: `AQ-SECRETARY-M28-RC2.3.zip` (0.29.0-rc2.3). Before you start, check the zip's sha256 against
`AQ-SECRETARY-M28-RC2.3-SHA256SUMS.txt`. Work in a disposable lab folder.
**Never run any step against the owner's real state, profile or browser.**

Arena did **not** run any step of this checklist on Windows. Arena's evidence comes from Linux only:
unit tests with injected ACL readers and writers, your unchanged targeted tests, and benchmarks. Every
Windows result must come from your run.

For each step, record the command, the exit code and the full output. Key contents must never appear in
any output; if they do, that is a defect.

Statuses before your run: D1, D3a, D3b, D4a and D4b are **LINUX-VERIFIED / WINDOWS-ACCEPTANCE-PENDING**.
D2a, D2b and the ACL rollback are **FIX-PROPOSED / WINDOWS-ACCEPTANCE-PENDING**: their Windows code paths
(icacls, GetNamedSecurityInfoW, SetNamedSecurityInfoW) cannot run on Linux.

## 0. Baseline

| # | Step | Expected |
|---|---|---|
| 0.1 | `python --version`, `ver`, `node --version` | recorded |
| 0.2 | Extract the zip. In the package root, run `certutil -hashfile <file> SHA256` on `aqsec\memory.py`, `aqsec\winacl.py` and `aqsec\store.py`, and compare each with `SHA256SUMS.txt` | match |
| 0.3 | `cd tests && python -B -m unittest discover -s . -p "test_*.py"` | 0 failures. Skips: the RC2.2 Windows set. The new files `test_rc23_corrective.py` and `test_rc23_performance.py` must show 0 failures. `GroupCommitCrashRealAgentMemory` needs the Agent-Memory components; if they are absent it is skipped, so report that skip. |

## 1. Your unchanged targeted reproductions (OC package C)

Run `harness\reproduce_targeted_defects.py` from your RC2.2 evidence package without modifying it, with
`AQ_ACCEPTANCE_SRC` set to the extracted RC2.3 root. Use the same Python and the same `mcp` package as
for RC2.2.

| # | Case | Test | RC2.2 (your result) | Expected on RC2.3 |
|---|---|---|---|---|
| 1.1 | D1 OC-RC2-001 | `MemoryAdversarial.test_newer_live_mission_state_must_survive_replaying_old_failed_write` | FAIL | PASS. The final Agent-Memory state is the newer `IN_PROGRESS`. The stale row ends `done` with `error` = `superseded:vN<=vM`. |
| 1.2 | D2a OC-RC2-002 | `AclAdversarial.test_acl_plan_does_not_leave_explicit_broad_parent_ace` | FAIL | PASS. No explicit AU (`S-1-5-11`) ACE remains on the state directory or on any child. |
| 1.3 | D2b | `AclAdversarial.test_local_account_group_read_grant_is_not_private` | FAIL | PASS. `S-1-5-113` is reported as not private. |
| 1.4 | D3a NB-1 | `ArchiveAdversarial.test_existing_quarantine_evidence_hash_must_match_index` | FAIL | PASS |
| 1.5 | D3b | `ArchiveAdversarial.test_local_missing_store_is_reported_as_transfer_failure` | FAIL | PASS. The transfer ends `failed` with error `local-store-unavailable`. No exception reaches the caller. |
| 1.6 | D4a | `AuthAdversarial.test_control_byte_operator_token_is_invalid_startup_material` | FAIL | PASS |
| 1.7 | D4b | `AuthAdversarial.test_bom_and_multiline_token_files_are_rejected_at_startup` | FAIL | PASS |

The HTTP leading-space case is a harness false positive: the HTTP server strips optional whitespace from
headers. It is not counted.

## 2. D2: key-file ACL remediation and rollback (main Windows item)

Use **two disposable copies** of an installation under a folder with broad ACLs, for example
`C:\AQ-Lab-RC23\`. To reproduce D2a, also add an explicit grant to the state directory before step 2.3:
`icacls <state> /grant *S-1-5-11:(OI)(CI)(RX)`. To reproduce D2b, add `icacls <state>\operator.token /grant *S-1-5-113:(R)`.
Run every command from the installation directory using `python -E -B -m aqsec --config secretary.json …`.

| # | Step | Expected |
|---|---|---|
| 2.1 | `init`, then `keys check` | `private: false`; findings list the SIDs (`S-1-5-11`, `S-1-5-113`, `BU` …) whatever the display language; exit 5 |
| 2.2 | `serve` | refuses with exit 3; remediation text contains no `/inheritance:r … /T` |
| 2.3 | `keys acl-plan` | `ok: true`. Your SID is detected. `executed: false`. Step 3 contains `/remove:g *S-1-5-11` (and any other explicit non-trusted grant). Every command is `-E`, never `-I`. |
| 2.4 | Run plan steps 1–4 exactly as printed, with the Secretary stopped | every icacls exits 0 |
| 2.5 | Run `icacls` and your `GetNamedSecurityInfoW` SDDL probe on the state directory, `operator.token`, `remote\master.key` and `secretary.sqlite3` | Directory: protected; only your SID, SY and BA with `(OI)(CI)F`; **no explicit AU**. Children: inherited (`ID`) and not empty. No AU, BU, WD or S-1-5-113 anywhere. |
| 2.6 | `keys check` (plan step 5) | `ok: true`, `database.openable: true`, `quick_check: ok`, exit 0 |
| 2.7 | Rotate the keys (plan step 6), run `start.bat`, log in to the UI with the new token | it starts, and the new key files are private (re-run 2.5) |
| 2.8 | **Rollback drill on the second copy.** Run plan steps 1–4, then `keys acl-rollback --dir-backup … --children-backup …` | read-only; prints `method` (`reset-to-inherited` for a default installation) and the exact commands; exit 0 |
| 2.9 | Run the printed method: `icacls "<state>" /reset /T /C`, **or** `keys acl-restore … --apply` if `native-dacl-restore` is printed | exit 0, with no SeRestorePrivilege needed (you are not elevated) |
| 2.10 | `keys acl-verify --dir-backup … --children-backup …` | `ok: true`, `different_objects: 0`, exit 0 (6 = differences remain). RC2.2's `/restore` left 12 objects different, with error 1300. |
| 2.11 | Repeat 2.8–2.10 on a copy whose backup contains an explicit or protected ACL (for example, set `icacls <state>\inbox /inheritance:d` before the plan) | `native-dacl-restore` is printed; the dry run lists the objects; `--apply` writes the DACLs; `acl-verify` reports identical |
| 2.12 | Guard checks: `keys acl-plan` with `state_dir` set to `C:\Users\<you>`, a UNC path, or `C:\AQ\..\Windows\state`, and with `--extra-sid S-1-1-0`. `keys acl-restore` with a backup that names an object outside the state directory. | each is refused with a reason and changes nothing |

## 3. D3: archive and transfer durability (mock uploader only)

| # | Step | Expected |
|---|---|---|
| 3.1 | Put a file into the quarantine path whose name already exists with different bytes | the index hash equals the stored bytes; the mismatching earlier file is kept under `.integrity-preserved\` |
| 3.2 | Queue a transfer, then delete its vault object before `tick` | the transfer ends `failed` / `local-store-unavailable`; the next `tick` is clean; a recovery event exists |
| 3.3 | Lock the vault file from another process (sharing violation) during `tick` | the transfer stays retriable (`next_attempt_at` is set) and succeeds once the lock is released |
| 3.4 | Scope | mock uploader only; nothing is claimed about real Drive or GitHub |

## 4. D4: authentication material

Stop the Secretary before each step, and restore a valid token afterwards.

| # | Step | Expected |
|---|---|---|
| 4.1 | `operator.token` containing a NUL byte | `serve` exits 3 with "malformed" and names the file, not its contents |
| 4.2 | UTF-8 BOM + token; two lines; Windows-1252 bytes; a trailing space | each: exit 3 |
| 4.3 | Token followed by a single CRLF, as Notepad saves it | accepted; the UI login works |
| 4.4 | `remote\master.key` truncated to 31 bytes | every command exits 5 with a short diagnosis |
| 4.5 | Recovery: delete the reported file and start again | a new key is generated; re-pair or re-enter the token |

## 5. Performance and recovery (re-run your own benchmark)

Run your `benchmark_replay.py`, or the adapted `benchmark_replay_rc23.py` from the evidence zip, on the
same i5-3450 machine with the same fixtures, at 100/500/1000/2000/5000 with 3 repetitions. Run it without
tracing (`AQ_BENCH_NO_TRACE=1`) and with tracing, and report both separately.

| # | Metric | RC2.2 on your machine (5000) | Expected on RC2.3 |
|---|---|---|---|
| 5.1 | Start-up until `Secretary()` returns | 69.77 s | bounded by `memory.startup_replay_budget_seconds` (default 2 s) plus fixed start-up cost |
| 5.2 | Time until readiness is `ready` (the backlog fully replayed) | 69.77 s (blocking) | lower than RC2.2. The result is what you measure; Arena's Linux numbers are not a Windows target. |
| 5.3 | Secretary SQLite connections / commits per replayed row | 5023 connections; 2 commits per row | 1 connection; about 1/32 commit per row (group commit) |
| 5.4 | Agent-Memory connections | 5000 | 5000 (unchanged: protected component, one connection per call) |
| 5.5 | Invariants | done = N, pending = 0, effects = N, both integrity checks ok | identical |
| 5.6 | With `"memory": {"startup_replay_budget_seconds": null}` | — | blocking start-up like RC2.2 (like-for-like comparison) |
| 5.7 | While readiness is `recovering`: `GET /api/health`, `GET /api/state`, create a mission | answered; health shows `readiness.state: recovering` |
| 5.8 | While readiness is `recovering`: `GET /api/missions/divergence` | 503 |
| 5.9 | E-STOP while recovering | `readiness.memory_replay.state: paused`; rows stay `pending`; after clearing the E-STOP, `tick` completes them with no duplicates |
| 5.10 | Ctrl+C while recovering, then restart | `stopped cleanly` within about 30 s; after the restart all rows are `done` and there are no duplicate Agent-Memory entries |

## 6. Regression of preserved fixes

Re-run your RC2.2 checklist items that passed (`docs\WINDOWS-ACCEPTANCE-RC2.2.md` sections 1, 2, 4,
5 and 6). This covers the BAT/PS1 scripts, the cp1252/Persian console, junction handling, notifications,
PWA, FastMCP, Playwright MCP synthetic, and the boundary checks. Expected: unchanged PASS.

## 7. Verdict

Report PASS, FAIL or NOT RUN for each item, with logs. A finding moves to `fix-verified` only after
your independent (non-reporter) verification.
