# RC2.2 Windows acceptance checklist (for the independent Windows executor)

Package: `AQ-SECRETARY-M28-RC2.2.zip` (0.29.0-rc2.2). Verify the zip sha256 against
`AQ-SECRETARY-M28-RC2.2-SHA256SUMS.txt` before starting. Use a disposable lab folder.
**Never run any step against the owner's real state, profile or browser.** Arena did not run any of
these steps on Windows. Every result below must come from the Windows run.

Record for each step: command, exit code, and full output (redact nothing except key contents; key
contents must never appear anyway).

## 0. Baseline

| # | Step | Expected |
|---|---|---|
| 0.1 | `python --version`, `ver`, `node --version` | recorded |
| 0.2 | Extract the zip; in the package root run `certutil -hashfile` on 3 files of your choice and compare with `SHA256SUMS.txt` | match |
| 0.3 | `cd tests && python -B -m unittest discover -s . -p "test_*.py"` | 0 failures. Skips = the RC2.1 Windows set (symlink privilege, OpenCode P1 component, POSIX-mode KeyPrivacy) + Playwright if `AQ_PLAYWRIGHT_MCP` is unset. The new `test_rc22_corrective` must report 0 failures; `test_unopenable_database…` skips on Windows by design. |

## 1. D1 / OC-RC2-001: durable replay (re-run your own harness)

| # | Step | Expected |
|---|---|---|
| 1.1 | Your `DurableMemoryRequirements.test_transient_replay_failure_remains_recoverable` against RC2.2 | PASS |
| 1.2 | Your `RealFastMCP.test_real_database_lock_during_replay_does_not_strand_mission` | PASS (mission present, row `done`) |
| 1.3 | Upgrade check: copy your RC2.1 lab state that contains stranded `failed` rows, start RC2.2 `init` | `recovery.memory_outbox_stranded.requeued` lists them; the rows end `done` once Agent-Memory is available |
| 1.4 | `GET /api/memory/outbox` with the token | 200, rows without stored arguments |

## 2. D3 / OC-RC2-003: corrupt remote object (mock uploader)

| # | Step | Expected |
|---|---|---|
| 2.1 | Your `IndependentArenaRecovery.test_actually_corrupt_remote_copy_can_recover` | PASS (`verified`) |
| 2.2 | Inspect `<mock_remote_dir>-quarantine\` | the corrupt bytes are kept (renamed, not deleted) |
| 2.3 | Audit view | `transfer.remote_replaced` entry present |
| 2.4 | Scope statement | mock uploader only; nothing about real Drive or GitHub |

## 3. D2 / OC-RC2-002 + W-09: ACL remediation (main Windows item)

Use a **disposable copy** of an installation under a broad-ACL folder (e.g. `C:\AQ-Lab-RC22\`, the
situation in your RC2.1 evidence: `D:AI(…)(A;ID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)`).

| # | Step | Expected |
|---|---|---|
| 3.1 | `python -I -B -m aqsec --config secretary.json init`, then `… keys check` | `private: false` (BU/AU listed), `accessible: true`, exit 5 |
| 3.2 | `serve` | refuses, exit 3, remediation text without any `/inheritance:r … /T` command |
| 3.3 | `… keys acl-plan` | `ok: true`, your SID detected (any display language), `executed: false`, 6 steps + rollback |
| 3.4 | Run plan steps 1–4 exactly as printed (stopped Secretary) | each icacls exits 0; backups created beside the state folder |
| 3.5 | `icacls <state>` and `icacls <state>\operator.token`, plus SDDL via your `GetNamedSecurityInfoW` probe, for the state dir, one existing file, one existing sub-folder file (e.g. `remote\master.key`), and the DB | dir: protected, user SID + SY + BA with `(OI)(CI)F`. Children: **inherited** (`ID`) from the state dir, **not** `D:PAI` empty; no BU/AU/WD |
| 3.6 | `… keys check` (step 5) | `ok: true`, `database.openable: true`, `quick_check: ok`, exit 0 |
| 3.7 | Rotate (step 6), `start.bat`, UI login with the new token, `init` | starts; new keys private (re-run 3.5 on the new key files) |
| 3.8 | New-file check: create a test file in `state\` and in `state\inbox\` | inherits the private ACL |
| 3.9 | Rollback drill on a second copy: steps 1–4, then both `/restore` commands | ACL equals the backup (compare `icacls` output before and after) |
| 3.10 | Guard checks: `… keys acl-plan` with `state_dir` = `C:\Users\<you>`, a UNC path, `C:\AQ\..\Windows\state`, `--extra-sid S-1-1-0` | each refused with a reason, `ok: false` |
| 3.11 | Lock-out diagnosis: on a throwaway copy, reproduce your RC2.1 `D:PAI` state, then run `health` and `keys check` | `health` exit 4 with "state database cannot be opened" (no traceback); `keys check` lists `empty-dacl(no-account-can-open)` / DB not openable, exit 5 |

## 4. ARENA-RC2-004: empty token fails closed

| # | Step | Expected |
|---|---|---|
| 4.1 | Stop; replace `state\operator.token` with an empty file; `serve` | exit 3, "key files are empty or truncated" |
| 4.2 | Delete the empty file; `serve` | new token generated; starts |

## 5. OC-RC2-004: favicon on Edge

| # | Step | Expected |
|---|---|---|
| 5.1 | Shipped `tests\ui\ui-smoke.js` with `AQ_BROWSER_CHANNEL=msedge` against a test instance (`remote.enabled=true`) | PASS with an empty `problems` array (no `/favicon.ico` 404) |
| 5.2 | Installed PWA after upgrade | icon visible; no stale page (service worker is network-first) |

## 6. Regression of preserved fixes

Re-run your RC2.1 checks for the 12 fix-verified OpenCode findings and ARENA-RC2-002/003 (BAT/PS1,
cp1252/Persian console, junction, notifications, PWA 18/18, FastMCP 3/3, Playwright MCP 3/3,
boundary 17/17). Expected: unchanged PASS.

## 7. Verdict

Report per item: PASS / FAIL / NOT RUN, with logs. Defects move to `fix-verified` only with your
(non-reporter) verification.
