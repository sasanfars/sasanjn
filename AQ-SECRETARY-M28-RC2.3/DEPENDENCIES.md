# Dependency manifest — AQ-Secretary 0.29.0-rc2.1

RC2.1 adds no dependency (Python stdlib only; `tools/browser` lock content unchanged apart from the package version field).

| Layer | Dependency | Version | Licence | Required? | Manifest |
|---|---|---|---|---|---|
| Runtime | CPython | ≥ 3.10 (tested 3.11.2) | PSF | **yes** | `scripts/install.*` checks it |
| Python packages | — (standard library only) | — | — | — | `requirements.txt` (empty by design) |
| Agent-Memory import | `mcp` (FastMCP) | 1.30.0 | MIT | optional (an import shim is used otherwise) | `requirements-optional.txt` |
| Browser controller (K) | Node.js | ≥ 18 (tested 22) | MIT | only if `browser_controller.enabled` | `tools/browser/package.json` → `engines` |
| Browser controller (K) | `@playwright/mcp` | **0.0.86** (exact) | Apache-2.0 | only for K | `tools/browser/package-lock.json` (with integrity hashes) |
| ↳ transitive | `playwright`, `playwright-core` | 1.66.0-alpha-2026-11-18 | Apache-2.0 | only for K | same lockfile |
| Browser binary | Microsoft Edge (Windows, preinstalled) / Google Chrome / Playwright Chromium | channel `msedge` by default | vendor | only for K | `secretary.json` → `browser_controller.browser` |
| Mobile app | — (browser-native PWA: Service Worker, WebCrypto, IndexedDB, WebAudio) | Chrome 120+ / Safari 16.4+ | — | phone only | `ui/mobile/manifest.webmanifest` |
| TLS certificates (remote access) | e.g. `mkcert` (owner's choice) | — | BSD-3 | only for remote access | `docs/REMOTE-ACCESS.md` |

Install the locked browser tools: `npm ci --prefix tools/browser --ignore-scripts` (done by `install.ps1 -WithBrowser` / `install.sh --with-browser`).

Not used: no web framework, no JS framework or bundler, no database server, no message broker, no Docker, no cloud services and no external notification or push providers.
