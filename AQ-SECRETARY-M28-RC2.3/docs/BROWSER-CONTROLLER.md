# Dedicated Browser Controller (module K) and AQ-CAPTCHA-HANDLER (module L)

The Secretary does **not** contain a browser engine or a browser-automation library. It starts the official **Microsoft Playwright MCP server** (`@playwright/mcp`, Apache-2.0, pinned to **0.0.86** in `tools/browser/package-lock.json`). It talks to it over stdio using the Model Context Protocol (`aqsec/mcp_stdio.py`, about 200 lines of stdlib JSON-RPC). Every MCP tool call passes through Secretary policy first.

## Install

| OS | Command | Browser |
|---|---|---|
| Windows 10/11 | `powershell -NoProfile -File scripts\install.ps1 -WithBrowser` | preinstalled **Microsoft Edge** (`"browser": "msedge"`), dedicated profile |
| Linux | `scripts/install.sh --with-browser` (add `--download-chromium` if no Chrome is installed) | `chrome`, `msedge` or Playwright Chromium |

Requires Node.js ≥ 18. `npm ci` installs exactly the locked packages: `@playwright/mcp`, `playwright` and `playwright-core`, all Apache-2.0. It runs with `--ignore-scripts`.

## Configuration (`browser_controller` in `secretary.json`)

```json
"browser_controller": {
  "enabled": true,
  "browser": "msedge",
  "headless": true,
  "profiles": {
    "research": {
      "agent": "opencode",
      "allowed_domains": ["example.org", "docs.example.org"],
      "allowed_actions": ["navigate", "snapshot", "click", "type", "wait_for", "tabs", "screenshot"],
      "status_markers": {"completed": ["Finished"], "failed": ["Error"], "running": ["In progress"]}
    }
  }
}
```

- **Profiles.**
  - One persistent user-data directory per profile: `state/browser/profiles/<name>`. Your everyday browser profile is never touched.
  - Each profile is bound to one agent. Sessions (MCP processes) are independent and per mission.
- **Domain policy.**
  - The domain allowlist is checked before navigation **and again after** every action, so a redirect off the allowlist halts the session as a `violation`.
  - `denied_domains` (default: arena.ai and lmarena.ai, including subdomains) wins unless the service is listed in `automation_permitted_services`. Add a service there **only after the service permits automation.** Arena web automation therefore stays disabled.
- **Action allowlist.** Each profile has its own action allowlist. Only 13 mapped MCP tools are reachable (`ACTION_TOOL`). `browser_evaluate`, `browser_run_code_unsafe`, `browser_network_request` and drag/drop are explicitly forbidden (`FORBIDDEN_TOOLS`).
- **Submit-type actions** (`click`, `fill_form`, `select`, `press_key`, `upload`, `handle_dialog`) need a `step_key`.
  - A step key that already succeeded is refused, so there is no double submission.
  - If the result of a submit is unknown (crash or timeout), the step becomes `unknown` and the operator decides: **Went through** or **Did not happen**. It is never repeated automatically.
- **Downloads.**
  - Each download is size-limited (`max_download_bytes`), SHA-256 hashed and secret-scanned, then ingested into the Archive (module C).
  - Partial downloads are never ingested.
- **Uploads.** Only files that are already stored in the Archive can be uploaded, and each upload needs a single-use owner approval (`browser.upload`).
- **Manual authentication.**
  - "Manual sign-in" opens a **headed** session. You sign in yourself, then click "Authentication complete".
  - The Secretary never types passwords: typing into fields whose name or label looks like a password, passcode, OTP/2FA or secret is refused, and so are URLs with embedded credentials (`test_credentials_are_never_typed`).
  - Cookies persist in the dedicated profile.
- **Emergency stop.**
  - Triggered from the header button, the phone, or `POST /api/browser/estop`.
  - It kills every MCP process immediately and refuses new actions. Only the desktop operator can clear it.
- **Forbidden launch arguments** (refused at start): `--port`, `--host`, `--endpoint`, `--cdp-endpoint`, `--remote-debugging*`, `--extension`, `--caps`, `--allow-unrestricted-file-access`, `--allowed-hosts` (`FORBIDDEN_ARGS`). No debugging port is ever published. MCP runs over stdio only.
- **Recovery.**
  - If the browser or MCP process dies, the session restarts with the same profile and re-opens the last URL with a GET only.
  - Restarts are limited by `max_restarts_per_hour`, which is enforced as a per-session total.
- **Audit.** Every action, policy decision, download and upload is written to the hash-chained audit log. Evidence (snapshots, screenshots) goes to `state/browser/evidence/`.

## AQ-CAPTCHA-HANDLER (module L): what it does and does not do

After every page change, `aqsec/challenge.py` checks the page snapshot for:
- reCAPTCHA, hCaptcha and Cloudflare Turnstile widgets
- "verify you are human" interstitials
- access-denied walls
- login or session-expiry walls

When it finds one:
1. The session is paused and the **mission** moves to `waiting-human`. Missions on other sessions keep running.
2. A **high** or **critical** notification goes to PET Desktop and the phone. It bypasses sleep mode.
3. The challenge is classified:
   - *browser access blocked*: the page itself is blocked
   - *server-side processing interrupted*: the remote job may still be running and must not be re-submitted
4. You solve it yourself, either in a manual (headed) session or on the service's own page. Then press **Re-check**. The session resumes only if the challenge is gone. Pending submit steps keep their dedupe keys, so nothing is sent twice.

**Automatic handling** exists only for **owner-controlled test pages** that use the vendors' **official always-pass test keys**:
- reCAPTCHA `6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI`
- hCaptcha `10000000-ffff-ffff-ffff-000000000001`
- Turnstile `1x00000000000000000000AA` / `…BB`

It requires both `challenge.auto_test_challenge: true` and the host being listed in `challenge.owner_test_sites`. It is **off by default**.

There is no solver, no third-party CAPTCHA service, no fingerprint evasion and no stealth plugin.

## Verified in this environment (real Playwright MCP + Chromium)

`tests/test_rc2_playwright_real.py` (3 tests) covers:
- navigate, then status running → completed
- a duplicate submit refused
- a download verified and archived with matching SHA-256
- an approved upload through the file chooser
- a CAPTCHA page pausing the session
- a screenshot
- an E-STOP killing the process
- an off-allowlist redirect giving `violation`
- a process kill followed by recovery with the same persistent profile

Run them with `AQ_PLAYWRIGHT_MCP="node tools/browser/node_modules/@playwright/mcp/cli.js"`. Optionally set `AQ_CHROMIUM`, `AQ_CHROMIUM_ARGS` and `AQ_CHROMIUM_ENV`. Without these variables the tests are skipped.

**Windows with Edge: PENDING** (not executed).
