# AQ-Secretary M28 — Unified Secretary (RC2, isolated / mock-first)

Missions: `AQ-M28-ARENA-SECRETARY-EVOLUTION-20261204-V1` (RC1) → `AQ-M28-ARENA-RC2-EXPANSION-20261204-V1` (RC2) → `AQ-M28-ARENA-RC2-RECONCILIATION-V1` (RC2.1) · Version `0.29.0-rc2.1`

Status: **Release candidate for isolated validation.**
- AQ-CORE-LOCK-001 ACTIVE
- LIVE / PILOT **NO-GO**
- Windows and physical-phone acceptance **PENDING** until actually executed

The Secretary is the owner's local control plane for multiple AI agents. It *tracks, routes, archives, verifies and notifies*. RC2 adds:
- continued work while the owner is away: a durable operations engine, a dedicated browser controller built on Microsoft Playwright MCP, and autonomous recovery
- human-in-the-loop handling of CAPTCHAs and logins
- an installable phone app (PWA) with secure, scoped remote control

It never circumvents challenges, never repeats an irreversible operation whose outcome is unknown, never calls external providers, and never exposes an unauthenticated endpoint.

## Quick start

```bash
scripts/install.sh --self-test [--with-browser]   # Linux: secretary.json + state/, 185 tests (browser tests skip without Playwright)
scripts/start.sh                                  # http://127.0.0.1:8728/  (token in state/operator.token) · phone app: /mobile
```

Windows 10/11: `powershell -NoProfile -File scripts\install.ps1 -SelfTest [-WithBrowser]`, then `scripts\start.bat`. See [docs/WINDOWS-INSTALL.md](docs/WINDOWS-INSTALL.md).

Requirements: Python ≥ 3.10, **standard library only**. The browser controller additionally needs Node.js ≥ 18 and the pinned `@playwright/mcp@0.0.86`. See [DEPENDENCIES.md](DEPENDENCIES.md).

## Modules

| Module | File | Summary |
|---|---|---|
| A Agent Registry | `aqsec/registry.py` | Agents, channels, tools, limits, permission profile; status ladder from report 09; ≥ *connected* requires Secretary-hashed evidence |
| B Data Router | `aqsec/router.py` | Plans a route from **verified** channel data; manual owner relay always available; external routes need approval |
| C Archive Manager | `aqsec/archive.py` | Inbox completion detection, identification, classification (AM classifier), SHA-256/MD5, dedupe, versions, quarantine, outbox packages, transfer queue with retry + readback |
| D Persistent Memory | `aqsec/memory.py` | Adapter over **Agent-Memory V1.4** (unchanged): mission mirror, verified evidence vs. claims, durable outbox |
| E Mission lifecycle | `aqsec/missions.py` | created → authorized → assigned → running → waiting-human / temporarily-unobservable → completed / failed → evidence-received → independently-accepted |
| F Browser bridge | `aqsec/browser.py`, `browser/*.user.js` | Observe-only events, CAPTCHA escalation (never bypass), user-initiated export; OFF by default |
| G AQ-PET | `aqsec/pet.py`, `config/pet-theme-default.json`, `ui/` | Priority state engine; replaceable theme (look + sound) |
| H QA coordination | `aqsec/qa.py` | Re-verifies **QA Adapter V1** sealed runs; approved adapter runs; known-defect register; release gates; Hypothesis/fast-check evidence |
| I Security | `aqsec/security.py`, `config/permissions.json` | Fail-closed permissions, approvals, protected paths, secret/injection scanning, hash-chained audit |
| J Control UI | `aqsec/server.py`, `ui/` | Local token-protected API + UI (agents, missions, human actions, transfers, archive, QA, notifications, models, health, security) |
| Channels | `aqsec/channels.py` | OpenCode P1: Secretary-side UUIDv4 `request_id` allocator + approved `lab.py enqueue` |
| Intelligence | `aqsec/intel.py` | Replaceable provider interface; default deterministic **mock**; read-only Model-Router view |
| **K Browser Controller** | `aqsec/browserctl.py`, `aqsec/mcp_stdio.py` | Dedicated Playwright MCP sessions (stdio): persistent profiles, domain/action allowlists, step dedupe, verified downloads → archive, approved uploads, manual sign-in, E-STOP, recovery |
| **L CAPTCHA handler** | `aqsec/challenge.py` | Detects challenges and login walls; mission → waiting-human; PET + phone notified; resume after re-check. Auto-handling only for owner test pages with official test keys. |
| **M PET Mobile** | `ui/mobile/` | Installable PWA: alerts, dashboards, approvals, E-STOP, sounds, sleep mode, history, replaceable character; no AI model |
| **N Remote control** | `aqsec/remote.py` | Pairing, HMAC-signed requests, nonces, expiring sessions, revocation, scopes, confirmations, TLS-only non-loopback |
| **O Operations engine** | `aqsec/ops.py` | Durable idempotent queue, scheduler, concurrency caps, agent availability, leases/checkpoints, retries/cooldowns, unknown-outcome handling, resource/budget/permission gates |
| **P Notification gateway** | `aqsec/gateway.py` | Provider-independent routing, priorities, dedupe, offline queue, receipts; local/mock transports |
| **Q Recovery** | `aqsec/recovery.py` | Browser/network/download/upload/session/agent/test/restart recovery; readback-first |
| **R API pool readiness** | `aqsec/apipool.py` | Capabilities, authorized selection, budgets, circuit breaker, permitted failover; mock transport only |
| Defect register | `aqsec/defects.py` | RC2 reconciliation of OpenCode RC1 findings; independent verification required |

## CLI

`python -m aqsec [--config secretary.json] <serve|init|health|tick|inventory|verify-audit|qa-import DIR|pbt-import FILE --tool T|ingest PATH|gate PRODUCT|backup|version>`

## Documents

**RC2:**
- **RC2.1:** [Reconciliation report](docs/AQ-M28-RC2.1-RECONCILIATION-REPORT.md) · [Windows acceptance checklist](docs/WINDOWS-ACCEPTANCE-RC2.1.md) · [Test results RC2.1](docs/TEST-RESULTS-RC2.1.md)
- [Delivery report](docs/AQ-M28-RC2-DELIVERY-REPORT.md)
- [Capability matrix](docs/CAPABILITY-MATRIX.md)
- [Test results](docs/TEST-RESULTS-RC2.md)
- [Security review](docs/SECURITY-REVIEW-RC2.md)
- [Defect register](docs/DEFECT-REGISTER.md)
- [Migration](docs/MIGRATION.md) and [Rollback](docs/ROLLBACK.md)
- [Remote access](docs/REMOTE-ACCESS.md)
- [Browser controller and CAPTCHA handler](docs/BROWSER-CONTROLLER.md)
- [Mobile and the Android/iOS assessment](docs/MOBILE.md)
- [Operations, gateway, recovery and API pool](docs/OPERATIONS.md)
- [Dependencies](DEPENDENCIES.md)

**RC1 (still valid for modules A–J):**
- [Architecture](docs/ARCHITECTURE.md)
- [Integration](docs/INTEGRATION.md)
- [Security review](docs/SECURITY-REVIEW.md)
- [Windows install](docs/WINDOWS-INSTALL.md)
- [RC1 matrix](docs/MATRIX.md)
- [Blocker register](docs/BLOCKERS.md)
- [RC1 test results](docs/TEST-RESULTS.md)
