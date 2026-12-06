#!/usr/bin/env bash
# AQ-Secretary M28 RC2 - install / self-test (Linux). Python stdlib only.
#   scripts/install.sh [--self-test] [--with-browser] [--download-chromium]
# --with-browser       npm ci of the pinned Playwright MCP (tools/browser, needs Node >= 18 + npm registry access)
# --download-chromium  additionally download Playwright's Chromium build (otherwise set browser_controller.browser
#                      to an installed channel such as "chrome" or "msedge", or executable_path)
# Never opens ports, never installs services/cron jobs, never changes system configuration.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
PY="${PYTHON:-python3}"
SELFTEST=0; BROWSER=0; CHROMIUM=0
for a in "$@"; do
  case "$a" in
    --self-test) SELFTEST=1 ;; --with-browser) BROWSER=1 ;; --download-chromium) BROWSER=1; CHROMIUM=1 ;;
    *) echo "unknown option $a"; exit 2 ;;
  esac
done
"$PY" -c 'import sys; assert sys.version_info >= (3, 10), "Python >= 3.10 required"'
if [ ! -f secretary.json ]; then
  cp config/secretary.example.json secretary.json
  echo "Created secretary.json from template - edit it before enabling RC2 features (all OFF by default)."
fi
mkdir -p state && chmod 700 state
if [ "$BROWSER" = 1 ]; then
  command -v node >/dev/null || { echo "Node.js >= 18 is required for the browser controller"; exit 1; }
  node -e 'process.exit(parseInt(process.versions.node) >= 18 ? 0 : 1)' || { echo "Node.js >= 18 required"; exit 1; }
  npm ci --prefix tools/browser --ignore-scripts --no-audit --no-fund
  if [ "$CHROMIUM" = 1 ]; then node tools/browser/node_modules/playwright/cli.js install chromium; fi
  node tools/browser/node_modules/@playwright/mcp/cli.js --version || true
fi
"$PY" -B -m aqsec --config secretary.json init
if [ "$SELFTEST" = 1 ]; then
  (cd tests && "$PY" -B -m unittest discover -s . -p "test_*.py")
fi
echo "Installed AQ-Secretary $("$PY" -B -m aqsec version). Start with: scripts/start.sh"
