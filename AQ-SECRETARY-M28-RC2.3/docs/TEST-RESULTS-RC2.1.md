# Test results: AQ-Secretary 0.29.0-rc2.1 (Arena sandbox)

Environment: Debian 12 container, 2 vCPU, Python 3.11.2, Node 22. Real Playwright MCP 0.0.86 with a Chromium build. **Linux only; Windows results are PENDING** (`WINDOWS-ACCEPTANCE-RC2.1.md`).
Raw logs: `docs/test-logs/rc2.1/`. The RC2 logs in `docs/test-logs/*.log` are kept unchanged as history.

## Suite composition (229 tests)

| Group | Tests |
|---|---:|
| RC1 suites (108; `test_security` and `test_server` carry OpenCode's W-TEST-01/02 hunks) | 108 |
| `test_server.test_oversized_content_length_gets_explicit_413` (OpenCode, new) | 1 |
| RC2 suites (77) | 77 |
| `test_windows_regressions.py` (OpenCode, unchanged file, SHA-256 `c5f7dc7c…0e16`) | 3 |
| `test_rc21_reconciliation.py`: OpenCodeBoundaries 8, QASealStrictness 8, ArchiveBoundaries 6, TransferBoundaries 6, MemoryOutbox 4, KeyPrivacy 7, defect-register file 1 | 40 |
| **Total** | **229** |

## Results

| Run | Result | Log |
|---|---|---|
| Full suite, working tree (components present, real Playwright MCP env) | **229/229 OK, 0 skipped** | `unittest-full.log` |
| Clean room: fresh copy, `scripts/install.sh --with-browser --self-test` (npm ci of the pinned MCP) | exit 0, **229 OK, skipped=26** (22 components not shipped, 1 frozen RC1 tree absent, 3 `AQ_PLAYWRIGHT_MCP` unset), `key_privacy.private: true` | `cleanroom-install.log` |
| Real Playwright tests against the installer-installed MCP | 3/3 OK | `cleanroom-playwright.log` |
| UI smoke on a live RC2.1 instance (18 desktop tabs, gateway, pairing, PWA SW control, signed mobile API, phone E-STOP → desktop) | PASS, 0 problems | `ui-smoke.json` (pairing code redacted) |
| Live start check | UI 200, `/api/health` 200 with token / 401 without, `/ui/mobile/` 302, `POST /api/transfers` with an unknown route → 400 | n/a |
| Negative: `serve` with `remote/master.key` at mode 0644 | exit 3, stderr JSON lists the file plus remediation, no key content | n/a |

## Before / after: OpenCode's own requirement tests

The tests were ported only in paths: source dir, a temporary runtime dir, and POSIX directory symlink instead of `mklink /J`. The runner is `test_oc_boundaries_port.py` / `test_oc_functional_port.py`.

| Suite | RC1 0.28.0-rc1 | RC2 0.29.0-rc2 | RC2.1 0.29.0-rc2.1 |
|---|---|---|---|
| `test_rc2_boundaries.py` (8 requirement tests) | 8 FAIL | **8 FAIL** | **8 OK** |
| `test_rc1_functional.py` (9 cases) | 7 OK + 2 Windows-only errors | 7 OK + 2 | 7 OK + 2 |
| `test_windows_regressions.py` (3) | n/a | 1 FAIL + 1 ERROR (cp1252) | 3 OK |

The 2 Windows-only errors are `cmd.exe` (junction creation) and `icacls.exe`, which do not exist on Linux.

## QA verifier compatibility

The stricter `verify_sealed_run` was run against all 22 sealed directories in the QA Adapter V1 component (20 genuine runs, the tamper fixture, and DELIVERY). All 20 genuine runs give the same `seal_ok`/`sums_ok`/status as RC2. The tamper fixture stays `TAMPERED-OR-INCOMPLETE`; it now reports status `UNVERIFIED` instead of echoing an unsealed `PASSED`.

## Not covered here (Windows / physical)

Covered only by OpenCode's Windows run, not here:
- real junction behavior
- reading the Windows DACL via `GetNamedSecurityInfoW`
- the `icacls` remediation command
- legacy console code pages on a real console
- `install.ps1` / `install.bat`
- the Edge channel
- the firewall prompt

Physical-mobile acceptance, OS toasts and audible sound also remain PENDING.
