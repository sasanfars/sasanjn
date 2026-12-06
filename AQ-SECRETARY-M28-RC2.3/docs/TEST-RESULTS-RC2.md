# Test results — AQ-Secretary 0.29.0-rc2

Environment: Debian 12 container, 2 vCPU, 3.9 GiB RAM, Python 3.11.2, Node 22. Real browser stack: **Microsoft Playwright MCP 0.0.86** with Chromium 158 (`@sparticuz/chromium` build, needed because the container has no system browser). Date: 2026-12-04 (UTC).

Raw logs are in `docs/test-logs/`.

## 1. Full unit / integration suite — **185 / 185 OK, 0 skipped** (`unittest-full.log`)

| Suite | Tests | Area |
|---|---:|---|
| test_approvals_missions | 17 | RC1 E: missions, approvals |
| test_archive_transfers | 20 | RC1 C: archive, transfers (incl. restart recovery count) |
| test_integration_components | 22 | RC1 real recovered components (Agent-Memory, QA Adapter, OpenCode P1, Model-Router) |
| test_pet_browser | 12 | RC1 F/G |
| test_security | 26 | RC1 I |
| test_server | 11 | RC1 J |
| **test_rc2_browser_challenge** | 21 | K + L with a protocol-level mock MCP server |
| **test_rc2_ops_recovery** | 23 | O + Q + R |
| **test_rc2_remote_gateway** | 26 | N + P + PWA serving + defect register + bind/TLS policy |
| **test_rc2_playwright_real** | 3 | K + L against the **real** Playwright MCP and Chromium |
| **test_rc2_migration** | 1 | RC1 state → RC2 → RC1 rollback, using the frozen RC1 code |
| **test_rc2_config** | 3 | Template defaults, MCP path resolution, credential-key refusal |
| **Total** | **185** | 108 RC1 (unchanged and still passing) + 77 RC2 |

Command:
```bash
cd tests
python -B -m unittest discover -s . -p "test_*.py" -v
```
The real-browser suite needs `AQ_PLAYWRIGHT_MCP` and is skipped without it.

## 2. Acceptance coverage (mission list → evidence)

| Required synthetic acceptance | Evidence |
|---|---|
| Browser interaction | `test_real_browser_end_to_end` (navigate, click, status markers, download, upload, screenshot) |
| Challenge detection and human-intervention simulation | real CAPTCHA page pauses the session; `test_challenge_pauses_one_mission_and_notifies_human`; `test_session_expired_requests_manual_auth` |
| Mobile notifications | `test_mobile_offline_queue_receipts_sleep_mode`, `test_approval_request_reaches_mobile`; UI smoke (alerts on the phone) |
| Remote authorization | `test_full_signed_flow`, `test_scopes_and_desktop_only`, `test_sensitive_actions_need_confirmation_and_desktop_only_approvals` |
| Unauthorized-device rejection | `test_unauthorized_and_replay_rejections`, `test_lockout`, `test_pairing_brute_force_burns_codes`; live preview: revoked device → 401 |
| Mission persistence | `test_pause_mission_and_checkpoint`, `test_restart_recovery_persists_and_holds_irreversible` |
| Restart recovery | the above, plus `test_real_crash_recovery_persistent_profile`, `test_crash_recovery_renavigates_without_replaying_submit` |
| Concurrent isolation | `test_concurrent_isolation_and_caps`, `test_blocked_agent_does_not_stop_others`, `test_paused_mission_blocks_browser_actions_only_for_that_mission` |
| Duplicate prevention | `test_idempotency_and_duplicate_prevention`, `test_submit_needs_step_key_and_duplicates_are_prevented`, `test_irreversible_unknown_outcome_is_never_repeated` |
| Transfer integrity | `test_download_verified_and_archived`, `test_transfer_readback_first_no_reupload`, `test_corrupt_remote_copy_is_reuploaded` |
| Security negative tests | forbidden tools/args, denied services, credentials never typed, replay, lockout, TLS bind policy, remote-denied actions, secret refusal in defect reports, external transports disabled, provider invoke without approval |

## 3. Desktop + mobile UI smoke in real headless Chromium — **PASS** (`ui-smoke.json`)

Script: `tests/ui/ui-smoke.js`, run against a live RC2 instance. Results:
- All **18** desktop tabs rendered with **0** console errors, **0** page errors and **0** HTTP errors.
- Gateway test notification shown.
- Pairing code created in the UI. The emulated phone (390×844, touch) paired using in-page WebCrypto signing.
- **Service worker controls the PWA** (`sw_controlled: true`).
- Status and alerts loaded, all 5 phone tabs exercised.
- The desktop lists the device.
- **E-STOP from the phone** reached the desktop (`estop: true`), and the operator cleared it.

The run found two defects, ARENA-RC2-002 and ARENA-RC2-003. Both are fixed and re-verified (see `DEFECT-REGISTER.md`).

## 4. Clean-room install — **OK** (`cleanroom-install.log`, `cleanroom-playwright.log`)

A fresh copy without `state/` or `node_modules` ran `scripts/install.sh --with-browser --self-test`:
1. `npm ci` from the lockfile installed `@playwright/mcp` 0.0.86.
2. `init` ran.
3. 185 tests ran with 26 expected skips:
   - 22: recovered components are not shipped
   - 1: no RC1 tree
   - 3: `AQ_PLAYWRIGHT_MCP` not set

Then the 3 real-browser tests were run against **the MCP installed by the installer**: 3/3 OK.

## 5. Live preview checks (sandbox, real MCP + Chromium)

Operator API:
- open a session, navigate to the synthetic site (status `running`)
- click with a step key (`completed`)
- download `report.txt` (verified, sha256 `794df5d7…2c05`, archived)
- navigate to `https://arena.ai/` → **409** "service has not permitted automation"
- screenshot (PNG)

Remote:
- pair, signed status/notifications/missions
- revoke → **401 `revoked-device`**

## 6. Other checks

- RC1 source freeze: **56/56 files unchanged** (SHA-256), no new files.
- Secret scan of the release tree with the Secretary's own scanner: **0 hits** in 96 text files. No preview operator token or remote master key present.
- Dangerous-primitive grep (`shell=True`, `eval(`, `exec(`, `pickle`, `yaml.load`, `os.system`): **0 hits**.

## 7. Not executed (PENDING)

- Windows 10/11 install, self-test, and Edge channel
- Physical Android and iOS phones: install, notifications, sounds
- LAN/VPN remote access with real certificates
- Web Push (PLANNED)
- Independent verification of ARENA-RC2-001/002/003
- The OpenCode RC1 Windows defect report (not yet received)
