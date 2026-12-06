#!/usr/bin/env bash
# RC2.2 independent UI smoke runner (Arena engineering pass; Linux headless Chromium, NOT Edge/Windows).
# Usage: run_smoke.sh <source-tree> <label> <port>
set -u
SRC="$1"; LABEL="$2"; PORT="$3"
OUTDIR="$(cd "$(dirname "$0")" && pwd)/$LABEL"
rm -rf "$OUTDIR"; mkdir -p "$OUTDIR"
WORK="$(mktemp -d /tmp/aq-smoke-XXXXXX)"
cat > "$WORK/secretary.json" <<EOF
{"state_dir": "$WORK/state", "server": {"host": "127.0.0.1", "port": $PORT},
 "remote": {"enabled": true}, "browser": {"enabled": true}}
EOF
cd "$SRC"
PYTHONDONTWRITEBYTECODE=1 python3 -B -m aqsec --config "$WORK/secretary.json" init > "$OUTDIR/init.json" 2>&1
PYTHONDONTWRITEBYTECODE=1 python3 -B -m aqsec --config "$WORK/secretary.json" serve > "$OUTDIR/server.log" 2>&1 &
SPID=$!
for i in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.2; done
# raw automatic-favicon probe: what the server answers for the URL browsers request implicitly
curl -s -o /dev/null -w "GET /favicon.ico -> %{http_code}\n" "http://127.0.0.1:$PORT/favicon.ico" > "$OUTDIR/favicon-probe.txt"
curl -s -o /dev/null -w "GET /ui/mobile/icon-192.png -> %{http_code} %{content_type}\n" "http://127.0.0.1:$PORT/ui/mobile/icon-192.png" >> "$OUTDIR/favicon-probe.txt"
PW=/tmp/m28/pw
BASE="http://127.0.0.1:$PORT" TOKEN_FILE="$WORK/state/operator.token" OUT="$OUTDIR/shots" \
AQ_PLAYWRIGHT_CORE="$PW/node_modules/playwright-core" AQ_CHROMIUM=/tmp/chromium \
AQ_CHROMIUM_ARGS="--no-sandbox --disable-gpu --no-zygote --single-process" \
AQ_CHROMIUM_ENV="{\"LD_LIBRARY_PATH\":\"$PW/chromelibs/al2023/lib:$PW/chromelibs/swiftshader\",\"FONTCONFIG_PATH\":\"$PW/chromelibs/fonts\"}" \
timeout 240 node "$SRC/tests/ui/ui-smoke.js" > "$OUTDIR/smoke-stdout.json" 2> "$OUTDIR/smoke-stderr.log"
echo "smoke_exit=$?" > "$OUTDIR/exit.txt"
kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
grep -h "favicon\|icon-192" "$OUTDIR/server.log" | sed 's/[0-9a-f]\{32,\}/<redacted>/g' > "$OUTDIR/server-icon-requests.log"
rm -rf "$WORK"
cat "$OUTDIR/exit.txt" "$OUTDIR/favicon-probe.txt"
