# AQ-M28-ARENA-RC2-RECONCILIATION-V1 — Reconciliation report and RC2.1 delivery

| | |
|---|---|
| Mission | AQ-M28-ARENA-RC2-RECONCILIATION-V1 (P0) |
| Input evidence | OpenCode `AQ-M28-RC1-WINDOWS-RECOVERY-REVIEW-V2.zip`, 1,395,603 B, SHA-256 `4c04d2d8d290e4b3e741539e24d9d86376408435d148d64143e21eb0fddad28f` (Drive folder `1AAFVHrjrWH5krFME1IZCYOEdE2S6DNQ-`) |
| Reviewed against | RC2 `0.29.0-rc2` (zip SHA-256 `b06d791e…dcd2f`, unchanged) and RC1 `0.28.0-rc1` (zip SHA-256 `c30f040c…4f2c`, unchanged) |
| Result | **9 of 9 major findings confirmed as still present in RC2**. Four minor items were confirmed and integrated. None were already resolved by RC2, and none were invalid. Corrected in **RC2.1 `0.29.0-rc2.1`**. |
| Windows acceptance | **PENDING**: requires independent OpenCode execution (`docs/WINDOWS-ACCEPTANCE-RC2.1.md`) |
| Status flags | AQ-CORE-LOCK-001 ACTIVE · F-01 LIVE / PILOT / Integrated Core LIVE **NO-GO** · physical-mobile acceptance PENDING |

## 1. Evidence verification

| Check | Result |
|---|---|
| Drive metadata (size / SHA-256) vs the values given by the operator | match |
| Local SHA-256 after download, external `.zip.sha256` sidecar | match `4c04d2d8…d28f` |
| `PACKAGE-SEAL.json` / `VERIFY-REPORT.*` / `READBACK.json` | consistent (`READBACK.json` ≡ `VERIFY-REPORT.json`) |
| Independent verification (Arena's own code) | 1,082 members, **1,081/1,081 manifest hashes OK**, `testzip()` no CRC error, no absolute/`..`/drive/backslash paths, no symlink entries, 3.17 MB uncompressed |
| `SHA256SUMS.txt` inside the zip vs the separate Drive copy | identical (`0cf9e503…c480`) |
| Embedded `original-rc1/AQ-SECRETARY-M28-RC1.zip` | **byte-identical to Arena's frozen RC1** |
| OpenCode `verify_package.py` | read first (stdlib, read-only, no network), then run isolated (`python3 -B -I`): PASS |
| Untrusted-content review | No instructions aimed at an agent were found in the content. The Drive URLs in it are only historical download-attempt records. `recovery/scripts/17_launcher_checks.py` (the only script with network code) and `build_package.py` were not executed. |

## 2. Per-finding reconciliation

Classification categories: **confirmed** / **already resolved in RC2** / **invalid** / **requires Windows verification**. "Reproduced on RC2" means OpenCode's own requirement test fails on the unmodified RC2 source in the Linux sandbox. For junctions the test uses the POSIX directory-symlink analog (`logs/rc21/repro-RC2-boundaries.log`).

| ID (register) | OpenCode | Sev | RC2 state (code inspection + reproduction) | Classification | RC2.1 correction | Regression tests | Windows verification still needed |
|---|---|---|---|---|---|---|---|
| OPENCODE-RC1-001 | W-MAJOR-01 unlisted `run.json` → PASS-VERIFIED | S1 | Same code in `qa.verify_sealed_run`. **Reproduced** on RC1 and RC2. | **confirmed** | Verifier now follows the QA Adapter V1's own `verify_sealed_dir` contract. Unlisted files are rejected (`workspace/` is excluded, as in the adapter), as are duplicates, escapes and links. The verdict input must be sealed, and `SEAL.files` must match. Checked against all 20 genuine adapter runs: identical seal/sums/status. | `OpenCodeBoundaries.test_unlisted_run_json…`, `QASealStrictness` (8) | no (platform-independent) |
| OPENCODE-RC1-002 | W-MAJOR-02 ancestor junction outside inbox followed | S2 | `ingest()` still used `stop=path` outside the inbox. **Reproduced** (symlink analog). | **confirmed**; fix **requires Windows verification** (real junction) | Ancestors are checked up to the filesystem root outside the inbox (up to the inbox inside it). The link is reported, never resolved first. | `OpenCodeBoundaries.test_outside_inbox_ancestor_junction_is_rejected` (uses `mklink /J` on Windows) | yes: real junction |
| OPENCODE-RC1-003 | W-MAJOR-03 junction-backed archive destination accepted | S2 | Startup only checked `is_protected` on the unresolved path. **Reproduced** (symlink analog). | **confirmed**; **requires Windows verification** | All 4 archive directories and their ancestors are checked before and after `mkdir`, and `is_protected` is also applied to the real path. Startup refuses on failure. | `…test_archive_destination_junction_refused`, `ArchiveBoundaries.test_store_with_linked_ancestor_refused` | yes: real junction |
| OPENCODE-RC1-004 | W-MAJOR-04 external approval never consumed | S2 | `process()` used only `approvals.status()`. **Reproduced**. | **confirmed** | Atomic consume, in the same transaction as awaiting-approval → pending, bound to (sha256, route, destination, name). A mismatched or already-consumed approval fails the transfer. Idempotent re-requests create no dangling approval. Retries and readback-first recovery of the same transfer row reuse its single consumption. | `…test_external_approval_is_consumed`, `TransferBoundaries` (4) | no |
| OPENCODE-RC1-005 | W-MAJOR-05 unknown route skips approval | S2 | Approval only for `drive/github/api`. **Reproduced** (mock uploader only, no real egress). | **confirmed** | Route allowlist = `router.ROUTE_ORDER`. Only `local-fs`, `mcp-stdio`, `uaf-queue` and `manual` skip approval. Unknown routes raise ValueError (HTTP 400). | `…test_unknown_route_cannot_bypass_approval`, `…test_non_local_known_route_requires_approval` | no |
| OPENCODE-RC1-006 | W-MAJOR-06 component API lacks `transfer.request` check | S2 | Unchanged in RC2. **Reproduced**. The HTTP route always passes the operator, so this is defense in depth (same limitation as OpenCode states). | **confirmed** (component level) | `Transfers` receives `Permissions` and fails closed. | `…test_unknown_principal_cannot_request_transfer`, `…test_agent_with_permission_may_request` | no |
| OPENCODE-RC1-007 | W-MAJOR-07 connected Agent-Memory failure loses mirror | S2 | Unchanged in RC2. **Reproduced** (injected fault). | **confirmed** | A connected failure is queued durably. Mission mirrors are queued as one `secretary.mirror_mission` row. Replay re-runs the conflict check against the authoritative Agent-Memory: a different mission under the same id becomes state `conflict` and is not touched. RC1/RC2 outbox rows replay unchanged. | `…test_connected_memory_failure_is_durably_queued`, `MemoryOutbox` (4) | no |
| OPENCODE-RC1-008 | W-MAJOR-08 corrupt ZIP payload stored | S2 | `_zip_risks` checked metadata only. **Reproduced**. | **confirmed** | After the metadata and bomb-ratio checks pass, every member is streamed in 1 MiB blocks (bounded memory) to verify CRC and size. Corrupt, encrypted (unverifiable) or unsupported members are quarantined. | `…test_zip_crc_failure_cannot_be_stored`, `ArchiveBoundaries` (zip cases) | no |
| OPENCODE-RC1-009 | W-MAJOR-09 install key files inherit `Users:(RX)` / `Authenticated Users:(M)` | S1 | Same 0600-only creation. RC2 additionally has `remote/master.key` (it derives all paired-device keys), so **RC2's exposure is larger**. Not reproducible on Linux. | **confirmed** (OpenCode Windows evidence); fix **requires Windows verification** | Read-only, locale-independent verification. Windows reads the DACL as SDDL via `GetNamedSecurityInfoW`, not localized `icacls` text; POSIX checks mode bits. Covers `operator.token`, `browser-pairing.key` and `remote/master.key`. `serve` refuses to start (exit 3) and prints the operator remediation; `init` reports `key_privacy`. **The software changes no ACLs**, since that needs separate authorization. | `KeyPrivacy` (7; the SDDL parser is tested with the SDDL equivalent of OpenCode's icacls evidence) | **yes**: ctypes SDDL read, refusal in a broadly-ACL'd install dir, remediation command |
| OPENCODE-RC1-010 | W-MINOR-01 CLI JSON crash on cp1252 | S3 | **Reproduced** on RC2 (Linux, `PYTHONIOENCODING=cp1252`). | **confirmed** | OpenCode patch integrated (`ensure_ascii=True`) | OpenCode `test_windows_regressions.py` (unchanged, sha `c5f7dc7c…`) | confirm on legacy console |
| OPENCODE-RC1-011 | W-MINOR-02 server startup diagnostic crash | S3 | **Reproduced** on RC2. | **confirmed** | Equivalent to OpenCode's patch: escaping is applied only when the console cannot encode the path | same | confirm |
| OPENCODE-RC1-012 | W-TEST-01 hard-coded `/srv/aq-state` | S4 | Present (Windows-only failure). | **confirmed** (evidence) | OpenCode patch hunk integrated verbatim | `ConfigFailClosed.test_state_prefix_follows_state_dir` | yes |
| OPENCODE-RC1-013 | W-TEST-02 Windows `ConnectionAbortedError` 10053 | S4 | Present (Windows-only). | **confirmed** (evidence) | OpenCode hunk verbatim, plus their header-first explicit-413 test | `ServerTests.test_body_limit_and_bad_json`, `…test_oversized_content_length_gets_explicit_413` | yes |

**On the OpenCode patch:** `windows-minor-fixes.patch` (SHA-256 `82374329…aa55`) was not applied mechanically. Each hunk was reviewed and reproduced (where possible), then re-applied by hand in the RC2.1 tree. Three hunks are byte-equivalent and one is functionally equivalent (`server.py`). OpenCode's new test file is included unchanged. None of OpenCode's other candidate RC1 changes exist, so nothing else was imported.

**Relation to Arena's own RC2 findings:** ARENA-RC2-001 (readback-first recovery) is related to, but distinct from, W-MAJOR-04. OpenCode's crash/restart functional case still passes on RC2 and RC2.1 (`transfers_reset = 1`).

## 3. RC2.1 change set (vs RC2 working tree)

- Runtime: `aqsec/qa.py`, `archive.py`, `memory.py`, `security.py` (key-privacy functions appended), `server.py` (key check and console-safe diagnostics), `cli.py` (ASCII JSON, `init.key_privacy`, `serve` exit 3), `app.py` (passes permissions to Transfers), `__init__.py` (version).
- Tests: `test_rc21_reconciliation.py` (40), `test_windows_regressions.py` (OpenCode, 3), `test_security.py` and `test_server.py` (OpenCode hunks plus 1 test).
- Config: `config/defects/OPENCODE-RC1-WIN-findings.json` (13 entries, import format, `source: opencode`).
- Docs: this report, `WINDOWS-ACCEPTANCE-RC2.1.md`, `TEST-RESULTS-RC2.1.md`, plus RC2.1 sections in WINDOWS-INSTALL, DEFECT-REGISTER, MIGRATION, ROLLBACK and SECURITY-REVIEW-RC2.
- **Unchanged:** UI (desktop and PWA), store schema (v2), dependencies (`tools/browser` lock content apart from the version field), RC2 modules K–R, install scripts.
- No database migration is needed. The new outbox states (`conflict`) and op (`secretary.mirror_mission`) fit the existing TEXT columns.

### Intentional behavior changes (security-driven, all documented)
1. A QA run directory with any unsealed file outside `workspace/` is now `TAMPERED-OR-INCOMPLETE`. Genuine adapter runs are unaffected.
2. Sources whose ancestors include a link or junction are quarantined. Archive directories behind a link or junction refuse startup; configure the real path.
3. Transfers via `browser`, `drive`, `github` or `api` need approval, and unknown routes are refused.
4. Encrypted ZIP members are quarantined as unverifiable.
5. `serve` refuses to start (exit 3) when key files are readable by broad local groups (Windows) or by group/other (POSIX).

## 4. Verified evidence (sandbox: Debian 12, Python 3.11.2, Node 22)

| Run | Result | Log |
|---|---|---|
| OpenCode boundary suite vs RC1 | 8 FAIL (reproduced) | `repro-RC1-boundaries.log` |
| OpenCode boundary suite vs RC2 | **8 FAIL (reproduced)** | `repro-RC2-boundaries.log` |
| OpenCode boundary suite vs RC2.1 | **8/8 OK** | `repro-RC2.1-boundaries.log` |
| OpenCode functional cases (RC1 / RC2 / RC2.1) | 7/7 portable OK on each. The 2 errors are `cmd.exe`/`icacls.exe`, which are Windows-only. | `repro-*-functional.log` |
| OpenCode Windows regressions vs RC2 / RC2.1 | 1 FAIL + 1 ERROR / 3 OK | `repro-RC2-windows-regressions.log`, full suite |
| Full suite RC2.1 (components and real Playwright MCP) | **229/229 OK, 0 skipped** | `unittest-full.log` |
| Clean-room `install.sh --with-browser --self-test` | **229 OK, skipped = 26** (22 components not shipped, 1 no RC1 tree, 3 no MCP env; same reasons as RC2). `key_privacy.private = true` | `cleanroom-install.log` |
| Real Playwright tests against the installer-installed MCP | 3/3 OK | `cleanroom-playwright.log` |
| Live RC2.1 server and UI smoke (18 tabs, PWA pairing, SW control, phone E-STOP) | PASS, 0 problems | `ui-smoke.json` |
| Negative: `serve` with an exposed `master.key` (0644) | exit 3, JSON error and remediation, no key content | sandbox run (see `TEST-RESULTS-RC2.1.md`) |
| Defect register: import of the 13 findings over HTTP (`source=opencode`) → `fix-proposed` | registered 13 / rejected 0; `rc2_release_blocked: true` until independent verification | `defect-register-export.json` |
| RC1 freeze (56 files) / RC2 originals | unchanged (see the receipt) | |

## 5. Hand-off and decision status

- All 13 defects are `fix-proposed`. `fix-verified` requires a **non-reporter verifier with the regression tests**, which is OpenCode's Windows acceptance run. `integrated` follows after that.
- The 9 majors keep `rc2_release_blocked = true` in the register by design until OpenCode verifies them on Windows.
- Arena does not claim Windows acceptance. Items marked "yes" in §2 can only be closed on Windows 10/11.
- No ACL was changed, no external service or provider was called, and no protected VM, VPS, Option E, M27 or Mission Runner path was touched. RC1 and RC2 archives are unchanged. AQ-CORE-LOCK-001 stays ACTIVE; LIVE and PILOT stay NO-GO.
