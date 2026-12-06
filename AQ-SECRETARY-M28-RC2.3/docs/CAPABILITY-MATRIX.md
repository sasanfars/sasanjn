# Capability matrix — AQ-Secretary 0.29.0-rc2 (valid for 0.29.0-rc2.1)

RC2.1 adds no capability. It corrects the 9 OpenCode Windows findings; see `AQ-M28-RC2.1-RECONCILIATION-REPORT.md`. Windows acceptance: PENDING.

Labels (one per row, strongest evidence wins):

- **TESTED-REAL**: implemented and exercised against the real dependency in this environment (real Microsoft Playwright MCP 0.0.86 + real Chromium, a real HTTP server, real headless-browser UI).
- **TESTED**: implemented and covered by automated tests using local or mock transports. No external service is involved.
- **SIMULATED**: implemented, but the acceptance path uses a simulator instead of the real counterpart (for example a mock uploader or an owner-controlled synthetic challenge page).
- **BLOCKED**: intentionally not done, because policy forbids it or a precondition is missing. The reason is given.
- **PLANNED**: not implemented in RC2.
- **PENDING**: implemented, but acceptance on the target platform has **not** been executed. That applies to Windows and to physical phones.

Test references use `file::test`. All runs: Linux container, Python 3.11, 185/185 OK (see `docs/TEST-RESULTS-RC2.md`).

## K — Dedicated Browser Controller (`aqsec/browserctl.py`, `aqsec/mcp_stdio.py`)

| Capability | Label | Evidence |
|---|---|---|
| Reuses Microsoft Playwright MCP (Apache-2.0, pinned 0.0.86) over stdio. No own browser engine. | TESTED-REAL | `test_rc2_playwright_real::test_real_browser_end_to_end` |
| Persistent dedicated profile per profile name (`state/browser/profiles/<name>`); the personal browser profile is never used | TESTED-REAL | `test_real_crash_recovery_persistent_profile` |
| Independent sessions/tabs per profile and agent; per-agent profile configuration | TESTED | `test_per_agent_profiles_and_action_allowlist` |
| Authorized navigation: domain allowlist checked before **and after** navigation (redirects) | TESTED-REAL | `test_real_redirect_off_allowlist_halts` |
| Action allowlist per profile | TESTED | `test_per_agent_profiles_and_action_allowlist` |
| Arena/LMArena denied by default (`denied_domains`), unlocked only via `automation_permitted_services` after the service permits it | TESTED (+ live preview: 409 on `https://arena.ai/`) | `test_domain_allowlist_and_denied_services` |
| Submit actions need a `step_key`; a duplicate `step_key` is refused (no double submission) | TESTED-REAL | `test_submit_needs_step_key_and_duplicates_are_prevented` + real e2e |
| Unknown submit outcome goes to `unknown` and needs an operator decision; never auto-repeated | TESTED | `test_crash_recovery_renavigates_without_replaying_submit` |
| Downloads: size limit, SHA-256, secret scan, ingest into the Archive (module C) | TESTED-REAL | real e2e (`report.txt` sha256 matches archive) |
| Uploads: only archive-stored files, single-use owner approval required | TESTED-REAL | real e2e (file chooser after approval) |
| Mission status detection from configured page markers (`status_markers`) | TESTED-REAL | real e2e (`running` → `completed`) |
| Session recovery after browser or MCP crash (re-launch, same profile, GET-only re-navigation) | TESTED-REAL | `test_real_crash_recovery_persistent_profile` (`restarts=1`) |
| Restart limit per session (`max_restarts_per_hour`, enforced as a per-session total) | TESTED | `test_restart_limit` |
| Manual authentication: headed session, the owner signs in, then "authentication complete". The Secretary never types credentials. | TESTED (headless sandbox; headed window not observable here) | `test_manual_authentication_flow`, `test_credentials_are_never_typed`, `test_session_expired_requests_manual_auth` |
| Emergency stop: kills all MCP processes, refuses new actions; only the desktop operator can clear it | TESTED-REAL | real e2e + `ui-smoke.js` (E-STOP from the phone) |
| Debug/remote ports refused (`--port`, `--host`, `--cdp-endpoint`, `--extension`, …) | TESTED | `test_forbidden_tools_and_launch_args`, `test_mcp_script_path_resolved_against_install_root` |
| Local audit of every browser action (hash-chained) | TESTED | `test_navigate_click_snapshot_and_evidence` |
| Microsoft Edge channel on Windows (`browser: "msedge"`) | PENDING (Windows) | template default; not executed |

## L — AQ-CAPTCHA-HANDLER (`aqsec/challenge.py`)

| Capability | Label | Evidence |
|---|---|---|
| Detects reCAPTCHA, hCaptcha, Turnstile, generic "verify you are human", Cloudflare interstitial, login/session-expiry walls | TESTED-REAL (synthetic page) | `test_detect_kinds` + real e2e (captcha page pauses session) |
| Classifies "browser access blocked" vs "server-side processing interrupted" | TESTED | `test_detect_kinds`, `test_challenge_pauses_one_mission_and_notifies_human` |
| Mission moves to `waiting-human` with state preserved; other missions continue | TESTED | `test_challenge_pauses_one_mission_and_notifies_human`, `test_paused_mission_blocks_browser_actions_only_for_that_mission` |
| Human intervention request to PET Desktop and Mobile (critical/high priority, bypasses sleep mode) | TESTED (+ UI smoke) | `test_rc2_remote_gateway::test_mobile_offline_queue_receipts_sleep_mode` |
| Resume after verification: re-check, then resume; step dedupe prevents duplicate submission | TESTED | `test_challenge_pauses_one_mission_and_notifies_human`, `test_submit_needs_step_key_and_duplicates_are_prevented` |
| Automatic handling only on **owner-controlled test sites** with the vendor's official always-pass **test keys**; off by default | SIMULATED | `test_owner_test_key_site_is_auto_handled_only_there`, `test_only_official_test_keys_accepted_for_auto_handling`, `test_auto_handling_off_by_default` |
| Solving or bypassing real challenges, CAPTCHA farms, fingerprint evasion | BLOCKED (policy: no circumvention) | not implemented by design |

## M — AQ-PET Mobile (`ui/mobile/`)

| Capability | Label | Evidence |
|---|---|---|
| Installable PWA (manifest, icons, service worker, standalone display); no AI model on the device | TESTED-REAL (headless Chromium: SW controls the page) | `tests/ui/ui-smoke.js` → `sw_controlled: true` |
| Pairing with a one-time code; HMAC request signing in the page (WebCrypto) | TESTED-REAL | `ui-smoke.js` (pair → signed calls) |
| Mission, agent and status dashboards; approvals list | TESTED-REAL | `ui-smoke.js` (all 5 tabs) |
| Test-completion, security/error and file-delivery notifications (via gateway) | TESTED | `test_rc2_remote_gateway` + `ui-smoke.js` |
| Human-intervention requests; approve/reject with second-step confirmation | TESTED | `test_rc2_remote_gateway::test_approval_request_reaches_mobile` |
| Emergency stop from the phone | TESTED-REAL | `ui-smoke.js` → `estop_after_mobile: true` |
| Configurable sounds per priority, sleep mode with critical exception, local history (IndexedDB), replaceable character image | TESTED (UI exercised; audio not audible headless) | `ui-smoke.js` settings tab |
| Foreground/background notifications via the service worker while the app is open or recently used | TESTED-REAL (permission flow not grantable headless) | code path + SW control |
| **Web Push** (server-initiated wake-up while the app is closed) | PLANNED | needs VAPID keys and a push service (FCM/APNs/Mozilla). That is an external provider, not authorized in RC2. |
| Android Chrome / iOS Safari physical-device acceptance | PENDING | see `docs/MOBILE.md` |

## N — Secure Remote Control (`aqsec/remote.py`, `aqsec/server.py`)

| Capability | Label | Evidence |
|---|---|---|
| Disabled by default (`/api/remote/*` → 404) | TESTED | `test_remote_disabled_is_404_and_pairing_throttle` |
| Pairing: one-time code (300 s, 5 attempts), per-IP throttle (429) | TESTED | same |
| Per-device key; HMAC-SHA256 over method, path, timestamp, nonce, session and body hash | TESTED | `test_full_signed_flow` |
| Replay protection (nonce store + ±120 s skew) | TESTED | `test_unauthorized_and_replay_rejections` |
| Expiring sessions (1 h) and devices (30 d); revocation takes effect immediately | TESTED-REAL | `test_session_expiry`, `test_revoked_device_queue_is_purged` + live preview (`revoked-device` 401) |
| Scoped permissions (view, notifications, approve, missions.control, estop, browser.view) | TESTED | `test_scopes_and_desktop_only` |
| Unauthorized/unknown device rejected; lockout after 10 failures | TESTED | `test_unauthorized_and_replay_rejections`, `test_lockout`, `test_pairing_brute_force_burns_codes` |
| Explicit confirmation for sensitive remote actions (approval.decide, mission.resume) | TESTED | `test_sensitive_actions_need_confirmation_and_desktop_only_approvals` |
| Desktop-only actions: clear E-STOP, pair, revoke; remote-denied: external transfer, permission change, provider invoke, … | TESTED | `test_scopes_and_desktop_only`, `test_remote_estop_immediate_and_clear_desktop_only` |
| Remote pause/resume of missions; status view | TESTED | `test_full_signed_flow`, `test_sensitive_actions_need_confirmation_and_desktop_only_approvals` |
| Optional secure browser viewing (screenshot, scope `browser.view`) | TESTED | `test_screenshot_view_is_read_only`, `test_scopes_and_desktop_only` |
| Encryption: TLS for any non-loopback bind (start refused otherwise) | TESTED | `test_non_loopback_requires_tls`, `test_tls_server` |
| No public endpoint by default, no debug ports, no desktop control (no input injection exists) | TESTED | bind policy + forbidden args; no such code |
| Persistent audit of every remote action | TESTED | `test_full_signed_flow` (audit rows) + `verify-audit` |
| Access over the internet (VPN/Tailscale/WireGuard) | PENDING (owner network setup; see `docs/REMOTE-ACCESS.md`) | not executed |

## O — Continuous Operations Engine (`aqsec/ops.py`)

| Capability | Label | Evidence |
|---|---|---|
| Durable SQLite job queue with unique idempotency keys (duplicate prevention) | TESTED | `test_rc2_ops_recovery` |
| Scheduler (interval/daily), reversible job kinds only | TESTED | `test_rc2_ops_recovery` |
| Concurrent independent missions (`max_concurrent=3`, `max_per_agent=1`); one blocked agent does not stop others | TESTED | `test_rc2_ops_recovery` (isolation) |
| Agent availability (available/busy/offline/blocked) | TESTED | same |
| Leases, checkpoints, restart recovery | TESTED | same |
| Retry limits, exponential cooldown, network-error classification | TESTED | same |
| Unknown outcome of irreversible jobs → `unknown`, operator resolves, never auto-repeated | TESTED | same |
| Resource monitoring (disk free, RSS) with admission control | TESTED | same |
| Budget and permission enforcement; provider jobs need an explicit `provider.invoke` approval | TESTED | same |
| Safe shutdown (stop leasing, wait, release) | TESTED | `test_safe_shutdown_marks_interrupted` |

## P — Notification Gateway (`aqsec/gateway.py`)

| Capability | Label | Evidence |
|---|---|---|
| Provider-independent; transports: desktop (PET), JSONL log, mock, mobile (pull with receipts) | TESTED | `test_rc2_remote_gateway::GatewayTests` |
| Sources: Secretary, PET, Browser Controller, Agent Registry, Missions, QA, Archive, Security | TESTED | same |
| Priorities, configurable routing, 300 s dedupe (repeat count), offline queue, idempotent receipts, at-least-once mobile delivery | TESTED | same |
| External transports (email, SMS, Telegram, push services) | BLOCKED (no external services during development, by mission rule) | — |

## Q — Autonomous Recovery (`aqsec/recovery.py`)

| Capability | Label | Evidence |
|---|---|---|
| Browser closure/crash, expired session, network loss | TESTED-REAL (crash) / TESTED | `test_rc2_playwright_real`, `test_rc2_ops_recovery` |
| Interrupted downloads: partial files never ingested | TESTED | `test_rc2_ops_recovery` |
| Failed/unknown uploads: readback first, re-upload only after a proven mismatch (ARENA-RC2-001) | TESTED / SIMULATED (mock uploader) | `test_transfer_readback_first_no_reupload` |
| Agent unavailability, incomplete tests flagged, system restart | TESTED | `test_rc2_ops_recovery` |
| Irreversible operations with unknown outcome never auto-repeated | TESTED | same |

## R — API Pool Readiness (`aqsec/apipool.py`, `config/api-pool.example.json`)

| Capability | Label | Evidence |
|---|---|---|
| Provider capability registry, authorized model selection, budgets, health/circuit breaker (3 failures / 300 s), permitted failover only | TESTED (mock transport) | `test_rc2_ops_recovery` |
| Import of the owner's own provider research (no duplication of that research) | TESTED | `/api/apipool/import` |
| Real provider invocation | BLOCKED (not authorized; owner is testing APIs separately) | mock transport only |

## Cross-cutting

| Item | Label |
|---|---|
| RC1 state → RC2 migration (schema v2, additive) and rollback (RC1 opens the migrated DB) | TESTED (`test_rc2_migration`) |
| Desktop control UI: 18 tabs incl. 7 RC2 panels + E-STOP | TESTED-REAL (`tests/ui/ui-smoke.js`, 0 errors) |
| Windows 10/11 install and self-test | PENDING (Windows executor) |
| RC1 source unchanged | TESTED (56-file freeze hash check) |
| Defect register for OpenCode RC1 Windows validation | TESTED (intake). OpenCode report: **not yet received**. |
