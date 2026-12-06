# Security review — RC2 additions (modules K–R)

Scope: the RC2 code added on top of RC1 (whose review is in `SECURITY-REVIEW.md` and still applies).

Reviewer: Arena (RC2 engineer). This is a **self-review**, so an independent review is still recommended before any LIVE use. AQ-CORE-LOCK-001 remains active, and LIVE/PILOT stay NO-GO.

## Attack surface

| Entry point | Auth | Notes |
|---|---|---|
| `GET /`, `/ui/*` (static) | none (static files only) | Path regex + containment check. CSP `default-src 'self'`, `nosniff`, `no-referrer`. |
| `/api/*` (operator) | `X-AQ-Token` (constant-time compare), Host allowlist | Unchanged from RC1. All RC2 operator routes sit behind it. |
| `POST /api/remote/pair` | one-time code | 404 when remote is disabled. Code: 300 s, 5 attempts. Per-IP throttle 20/15 min → 429. |
| `POST /api/remote/session`, `/call`, `/confirm`, `/session/close` | per-device HMAC signature + session + nonce | ±120 s skew, nonce replay store, lockout after 10 failures, scopes, confirmation step, desktop-only actions |
| `POST /api/browser/event` | browser pairing key (RC1) | Unchanged |
| Playwright MCP | **stdio only** | No TCP port. `--port/--host/--endpoint/--cdp-endpoint/--remote-debugging*/--extension/--caps/--allowed-hosts/--allow-unrestricted-file-access` refused at start. |

Network exposure: the server binds `127.0.0.1` by default. **Any non-loopback bind requires TLS**, or startup fails (`BindPolicyTests`).

## Findings and controls

| # | Topic | Result |
|---|---|---|
| S-1 | Unauthenticated public endpoint | None. Remote is off by default (404). Pairing needs a desktop-generated code. |
| S-2 | Browser debugging ports | None. Stdio transport; forbidden args enforced (`test_forbidden_tools_and_launch_args`). |
| S-3 | Unrestricted desktop control | Not possible. No input-injection or shell code exists. The phone's action list is closed (`status`, `missions`, `agents`, `approvals`, `notifications`, `notification.receipt`, `mission.pause/resume`, `challenge.recheck`, `approval.decide`, `estop`, `settings.update`). |
| S-4 | Replay / forgery | Nonce plus timestamp plus body hash inside the HMAC. Replays rejected (`test_unauthorized_and_replay_rejections`). |
| S-5 | Stolen phone | Revocation is immediate (sessions dropped, queue purged). Devices expire after 30 d. Sensitive actions need confirmation. E-STOP can only be **cleared** on the desktop. |
| S-6 | Device key storage | The server derives device keys from a 0600 master key and stores none. The phone keeps a non-extractable WebCrypto key. |
| S-7 | Browser arbitrary JS / network | `browser_evaluate`, `browser_run_code_unsafe`, `browser_network_request` and drag/drop are forbidden. Only 13 mapped tools are reachable. |
| S-8 | Credential handling | Typing into password/OTP/secret fields is refused, as are credentials in URLs. Manual sign-in by the owner. Config rejects credential-like keys. |
| S-9 | CAPTCHA / anti-bot | No solver, no third-party service, no stealth. Auto-handling only for owner test pages with the vendors' official test keys; off by default. |
| S-10 | Arena automation | arena.ai and lmarena.ai are in `denied_domains` and need explicit `automation_permitted_services` to unlock. The live preview returned 409 for `https://arena.ai/`. |
| S-11 | Duplicate irreversible operations | Submit steps are deduped. Unknown outcomes go to the operator. Uploads after a crash: readback first (ARENA-RC2-001). Ops irreversible jobs are never auto-retried. |
| S-12 | Provider / paid calls | The API pool uses a mock transport only. Provider jobs need a single-use `provider.invoke` approval, and remote cannot grant it. |
| S-13 | XSS in UIs | Desktop: all data goes through `esc()` or `textContent`; raw interpolations are only integers or constant strings (reviewed). Mobile: **zero `innerHTML`**, DOM built with `textContent`. CSP blocks inline scripts. |
| S-14 | Downloads | Size limit, SHA-256, secret scan, archive ingest. Partial files are never ingested. Uploads only from archive-stored items, with approval. |
| S-15 | Defect reports | Treated as untrusted data: schema check, secret refusal, injection flags only, no auto-apply of patches. |
| S-16 | Dangerous primitives | `grep` for `shell=True`, `eval(`, `exec(`, `pickle`, `yaml.load` and `os.system` in `aqsec/`: **no hits**. Subprocess calls use argv lists. |
| S-17 | Supply chain | One npm dependency tree, pinned with integrity hashes (`tools/browser/package-lock.json`: `@playwright/mcp` 0.0.86, `playwright`/`playwright-core` 1.66.0-alpha-2026-11-18, all Apache-2.0). `npm ci --ignore-scripts`. Python is stdlib only. |
| S-18 | Secrets in the delivery | Secret scan of the release tree with the Secretary's own scanner: see `TEST-RESULTS-RC2.md` (0 hits required for packaging). |

## Residual risks / recommendations

1. **Plain-HTTP override** (`allow_plain_http_non_loopback`) exists for TLS-terminating proxies. Keep it `false` on real installs.
2. **Playwright alpha build.** `@playwright/mcp` 0.0.86 depends on a `playwright` 1.66 *alpha*. Re-pin to a stable release when one ships, and re-run `test_rc2_playwright_real`.
3. **Mobile push** while the app is closed needs an external push provider (PLANNED). Until then, critical alerts reach the phone only when the PWA is open or recently used. The desktop PET remains the primary channel.
4. **Self-review.** An independent review (OpenCode or owner) is pending, together with independent verification of ARENA-RC2-001.
5. **Windows-specific checks are PENDING.** These are Edge channel, the firewall prompt (allow Private only), and file ACLs on `state/remote/master.key`. On Windows, mode 0600 is advisory; rely on the user-profile ACL.

## RC2.1 addendum (0.29.0-rc2.1): OpenCode Windows findings

OpenCode's independent Windows review of RC1 found 9 major issues. All 9 were still present in RC2 and are corrected in RC2.1 (see `AQ-M28-RC2.1-RECONCILIATION-REPORT.md`):
- QA seals are re-verified with the adapter's own contract.
- Link and junction checks cover source ancestors and archive directories.
- The transfer boundary enforces a route allowlist, permissions, and single-use approvals bound to transfer parameters.
- Agent-Memory handoff is durable, with conflict-safe replay.
- ZIP members are CRC-verified.
- Key-file privacy is verified.

Item 5 above is superseded for key files. RC2.1 no longer relies on the user-profile ACL; it **verifies** the DACL (SDDL, locale-independent) of `operator.token`, `browser-pairing.key` and `remote/master.key`, and refuses to serve when broad local groups have access. The software changes no ACLs. The Windows execution of this check is PENDING (OpenCode acceptance).
