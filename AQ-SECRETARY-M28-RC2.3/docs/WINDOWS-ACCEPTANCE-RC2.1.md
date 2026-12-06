# Windows acceptance checklist: AQ-Secretary 0.29.0-rc2.1 (for independent OpenCode execution)

Purpose: independently verify, on Windows 10/11, the RC2.1 corrections for OpenCode findings W-MAJOR-01..09, W-MINOR-01/02 and W-TEST-01/02. Then move the register entries `OPENCODE-RC1-001..013` to `fix-verified` (verifier: OpenCode, which is not the reporter account).
Arena has NOT executed anything on Windows. Every item below is open until OpenCode records its result.

Rules: synthetic data only, an ordinary non-admin account, and a fresh test directory. Do not change any ACL except where step 6b explicitly asks for an operator decision. Do not use providers, paid services or protected VM/VPS/Option E/M27/Mission Runner paths. AQ-CORE-LOCK-001 ACTIVE; LIVE/PILOT NO-GO.

## 0. Integrity (before extraction)

| # | Check | Expected |
|---|---|---|
| 0.1 | `certutil -hashfile AQ-SECRETARY-M28-RC2.1.zip SHA256` vs `AQ-SECRETARY-M28-RC2.1.zip.sha256` | match |
| 0.2 | After extraction: every line of the inner `SHA256SUMS.txt` (PowerShell `Get-FileHash`) | all match |
| 0.3 | `python -B -m aqsec version` | `0.29.0-rc2.1` |

## 1. Install and self-test (two install locations)

| # | Command | Expected |
|---|---|---|
| 1.1 | Under the user profile (e.g. `%USERPROFILE%\AQ-RC21-QA\`): `powershell -NoProfile -File scripts\install.ps1 -SelfTest -WithBrowser` | exit 0. In the init JSON, `key_privacy.private: true`. Self-test OK; skips only for absent components, the RC1 tree and MCP env, and the 1 privileged-symlink case. |
| 1.2 | Same with `scripts\install.bat --self-test` in a second fresh directory | same |
| 1.3 | In the OpenCode V2 location style (e.g. `C:\Aquorimera-Lab\…\install-ps1\`, broad inherited ACLs) | init exit 0, but `key_privacy.private: false`, listing `BU`/`AU` rights for `browser-pairing.key` and `remote\master.key`, plus a remediation text |
| 1.4 | Record `python --version`, `node --version`, full installer output | stored as evidence |

## 2. Requirement tests (OpenCode's own suite, now inside RC2.1)

| # | Command (from `tests\`) | Expected |
|---|---|---|
| 2.1 | `python -B -m unittest -v test_rc21_reconciliation` | all OK. `OpenCodeBoundaries` uses **real `mklink /J` junctions** on Windows. The 3 POSIX-only `KeyPrivacy` cases are skipped on Windows. |
| 2.2 | `python -B -m unittest -v test_windows_regressions` | 3 OK. Run once more with `set PYTHONIOENCODING=cp1252`. |
| 2.3 | OpenCode's original `validation\test_rc2_boundaries.py` with `ROOT/'candidate'` pointed at the RC2.1 tree | **8/8 OK** (all 8 failed on RC1) |
| 2.4 | OpenCode's `validation\test_rc1_functional.py` against RC2.1 | 9/9 OK, including the inbox junction and the read-only icacls capture |
| 2.5 | Full suite: `python -B -m unittest discover -s . -p "test_*.py"` | OK |

## 3. Junction behavior (W-MAJOR-02/03), manual

| # | Step | Expected |
|---|---|---|
| 3.1 | `mklink /J C:\…\alias C:\…\outside-target`, then put a file in the target and run `python -B -m aqsec --config secretary.json ingest C:\…\alias\proof.txt` | `"status": "quarantined"`, reasons `link-or-reparse-point`, `copied: false`, nothing in `state\store` |
| 3.2 | Set `archive.store` in a test config to a junction path, then run `init` | refuses with "archive directory or one of its parents is a link/junction/reparse point"; nothing created in the target |
| 3.3 | Same with a junction as a parent of `archive.quarantine` | refuses |
| 3.4 | Normal inbox drop (non-linked) | stored |
| 3.5 | Note: a state directory inside a OneDrive-synced folder (cloud-file reparse points) may be refused | record the observation |

## 4. Transfers / approvals (W-MAJOR-04/05/06)

Covered by 2.1. Optional UI check: request a `drive` transfer in the desktop UI and approve it. Expected: the transfer reaches `verified` (mock uploader) and, in Security/Audit, the approval shows `approval.consume` with the transfer id. A request with route `evil-route` via the API returns HTTP 400.

## 5. QA seal and ZIP (W-MAJOR-01/08), Agent-Memory (W-MAJOR-07)

Covered by 2.1 and 2.3. Optional: import a genuine QA Adapter V1 run (`python -m aqsec qa-import <run>`). Expected: verdict unchanged from RC2 (e.g. `PASS-VERIFIED` for demo-benign). Add any file to the run directory: expect `TAMPERED-OR-INCOMPLETE`.

## 6. Key privacy (W-MAJOR-09): the main Windows-only item

| # | Step | Expected |
|---|---|---|
| 6.1 | Install in the broad-ACL location (1.3), then `scripts\start.bat` (or `python -B -m aqsec --config secretary.json serve`) | **refuses to start, exit code 3**. stderr JSON `"key files are not private"` lists `operator.token`, `browser-pairing.key`, `remote\master.key` with `BU:…`/`AU:…`, plus a remediation. No key content printed. |
| 6.2 | Read-only cross-check: `icacls state\operator.token` (and the 2 others) | the same groups as reported in 6.1 |
| 6.3 | Install under `%USERPROFILE%` (1.1), then start | starts normally; the UI works with the token |
| 6.4 | Localized Windows (if available, e.g. German/Persian UI) | same result as 6.1/6.3 (SDDL is locale-independent) |
| 6b | **SUPERSEDED, DO NOT RUN (OC-RC2-002: locks existing files out; see docs\WINDOWS-INSTALL.md, RC2.2 section).** Original RC2.1 text: **Operator decision, not automatic:** apply the printed remediation (`icacls "<state>" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /T`) in the broad-ACL test install. Then delete the 3 key files to rotate them, start, and re-check with `icacls`. | starts. The keys show only the user, SYSTEM and Administrators. Record whether the command and its propagation work as documented. **Arena has not verified this command on Windows.** |

## 7. Launchers, console, UI

| # | Step | Expected |
|---|---|---|
| 7.1 | Persian state path, legacy console (`chcp 1252`): `init` and `serve` | no `UnicodeEncodeError`; JSON shows `\u…` escapes; server diagnostic escaped |
| 7.2 | `start.bat` / `start.ps1`, then Ctrl+Break | HTTP 200, clean stop message, `clean_shutdown=1` |
| 7.3 | UI smoke (optional, test instance with `remote.enabled=true`): `set BASE=…`, `set TOKEN_FILE=state\operator.token`, `set AQ_BROWSER_CHANNEL=msedge`, `node tests\ui\ui-smoke.js` | `"result": "PASS"` |
| 7.4 | Real browser: `set AQ_PLAYWRIGHT_MCP=node tools\browser\node_modules\@playwright\mcp\cli.js`, `set AQ_BROWSER_CHANNEL=msedge`, then `python -B -m unittest test_rc2_playwright_real` | 3 OK |

## 8. Recording the verdict

For each `OPENCODE-RC1-0xx`, record PASS/FAIL with the raw log. On PASS, run `POST /api/defects/<id>/update` with `{"to":"fix-verified","verified_by":"opencode","note":"<log ref>"}`. The verifier must differ from the reporting account. On FAIL, record the reproduction as a new `OC-RC2-0xx` defect and do not patch silently.

Still out of scope here (unchanged): OS toast delivery and audible sound, physical-mobile acceptance, the live-site exporter, LIVE/PILOT.
