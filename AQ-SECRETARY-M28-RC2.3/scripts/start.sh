#!/usr/bin/env bash
# Start AQ-Secretary on 127.0.0.1:8728 (override: scripts/start.sh --host 127.0.0.1 --port 8730)
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
exec "${PYTHON:-python3}" -B -m aqsec --config secretary.json serve "$@"
