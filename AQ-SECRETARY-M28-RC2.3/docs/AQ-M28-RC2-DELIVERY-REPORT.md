# AQ-M28 RC2 — Delivery report

Mission `AQ-M28-ARENA-RC2-EXPANSION-20261204-V1` · Product **AQ-Secretary 0.29.0-rc2** · Engineer/reviewer: Arena · 2026-12-04

Status:
- **RC2 delivered for isolated validation.** AQ-CORE-LOCK-001 ACTIVE.
- LIVE / PILOT / Integrated Core LIVE: **NO-GO**.
- Windows and physical-mobile acceptance: **PENDING**.
- RC1 (0.28.0-rc1) preserved unchanged.

## What was delivered (functional software)

| Module | Delivered | Main label |
|---|---|---|
| K Dedicated Browser Controller | `aqsec/browserctl.py` + `aqsec/mcp_stdio.py`, reusing **Microsoft Playwright MCP 0.0.86** (pinned lockfile). No browser engine was written. | TESTED-REAL |
| L AQ-CAPTCHA-HANDLER | `aqsec/challenge.py`: detect → waiting-human → notify PET and phone → re-check → resume, with no duplicate submit. Test-key auto-handling only on owner pages, off by default. No circumvention. | TESTED-REAL (synthetic) / SIMULATED (auto) |
| M AQ-PET Mobile | `ui/mobile/` installable PWA with no AI model. Web Push is PLANNED (needs an external push provider). Android/iOS assessment in `docs/MOBILE.md`. | TESTED-REAL (headless) · phones PENDING |
| N Secure Remote Control | `aqsec/remote.py`: pairing, HMAC signing, nonces, expiring sessions, revocation, scopes, confirmations, TLS-only non-loopback, audit | TESTED |
| O Continuous Operations | `aqsec/ops.py`: durable idempotent queue, scheduler, concurrency caps, availability, leases/checkpoints, retries/cooldowns, unknown-outcome gate, resources/budget/permissions, safe shutdown | TESTED |
| P Notification Gateway | `aqsec/gateway.py`: routing, priorities, dedupe, offline queue, receipts, sleep mode; local/mock transports only | TESTED |
| Q Autonomous Recovery | `aqsec/recovery.py`: browser, network, download, upload (readback first), session, agent, tests, restart | TESTED |
| R API Pool readiness | `aqsec/apipool.py`: capabilities, authorized selection, budgets, circuit breaker, permitted failover; **mock transport only**; owner research importable, never auto-authorized | TESTED |
| Desktop UI | 7 new panels (Operations, Browser, Remote & Mobile, Gateway, RC2 defects, Recovery, API pool) + E-STOP | TESTED-REAL (UI smoke) |
| Defect reconciliation | `aqsec/defects.py` + `docs/DEFECT-REGISTER.md` | TESTED; OpenCode report not yet received |

## Evidence summary

- **185/185 tests OK, 0 skipped** (108 RC1 + 77 RC2). This includes 3 tests against the real Playwright MCP and Chromium and 1 RC1→RC2→RC1 migration test.
- **UI smoke in real headless Chromium: PASS.** 18 desktop tabs and the phone PWA: pairing, signed calls, service-worker control, E-STOP. 0 console, page or HTTP errors.
- **Clean-room install: OK.** `install.sh --with-browser --self-test`, then the real-browser tests run against the installer-installed MCP: 3/3 OK.
- RC1 freeze: 56/56 unchanged. Secret scan: 0 hits. Dangerous-primitive grep: 0 hits.

## Defects

- **ARENA-RC2-001** (S2, major): RC1 restart recovery re-uploaded interrupted uploads without readback. Fixed with readback first.
- **ARENA-RC2-002** (S4): the phone opened duplicate sessions, causing a single 401. Fixed.
- **ARENA-RC2-003** (S3): `/mobile` was outside the service-worker scope. Fixed.

All three are fixed and regression-tested. They are registered as `reported` because Arena is the reporter. An **independent verifier is required**, and until then the register shows `rc2_release_blocked: true` for the open major defect. That is intentional gating, not a test failure.

**OpenCode RC1 Windows validation:** no report had been received (checked in Drive). The intake is ready. No unverified patch was merged.

## Constraint compliance

| Constraint | How it is met |
|---|---|
| Preserve RC1 unchanged | Separate RC2 tree; RC1 hash freeze verified; RC1 Drive artifacts untouched |
| No browser engine | Reuses Playwright MCP over stdio |
| No unauthenticated public endpoint, no debug ports, no unrestricted desktop control | Remote off by default (404); signed and scoped calls; TLS-only non-loopback; forbidden MCP args; no input injection exists |
| No CAPTCHA/anti-bot circumvention | Human-in-the-loop only; official test keys on owner pages only, off by default |
| Arena automation disabled | `denied_domains` (arena.ai, lmarena.ai); live 409 |
| No provider or paid action | API pool mock only; `provider.invoke` approval gate; not grantable remotely |
| No auto-repeat of irreversible unknown outcomes | Ops `unknown` gate, browser step dedupe, readback-first uploads |
| Mobile without its own AI model | PWA displays and confirms only |
| Local/mock notification transports | desktop, log, mock, mobile-pull only; external transports disabled (tested) |
| No silent merge of unverified patches | Defect register: patches stored as evidence, never applied; independent verifier required |
| Windows/physical mobile PENDING | Labelled PENDING everywhere |

## Package contents (`AQ-SECRETARY-M28-RC2.zip`)

- Source: `aqsec/`
- Desktop UI: `ui/`
- Mobile PWA: `ui/mobile/`
- Config templates: `config/`, including `api-pool.example.json` and `defects/ARENA-RC2-findings.json`
- Windows and Linux install scripts: `scripts/`
- Dependency manifests: `requirements*.txt`, `tools/browser/package*.json`, `DEPENDENCIES.md`
- Tests: `tests/`, including `tests/ui/ui-smoke.js`
- Test logs and screenshots: `docs/test-logs/`, `docs/evidence/`
- Docs: security review, defect register, migration and rollback, capability matrix, remote access, browser/CAPTCHA, mobile assessment, operations

## Next steps for the owner

1. Run the Windows acceptance on an authorized Windows executor (`docs/WINDOWS-INSTALL.md` → RC2 additions) and record the outputs.
2. Have OpenCode (or the owner) verify ARENA-RC2-001…003 independently and import the OpenCode RC1 report.
3. Physical phone test: Android Chrome and iOS Safari 16.4+ on the home Wi-Fi with an mkcert certificate (`docs/REMOTE-ACCESS.md`).
4. Decide whether to authorize a Web Push provider (FCM/APNs), which is needed for alerts while the app is closed.
