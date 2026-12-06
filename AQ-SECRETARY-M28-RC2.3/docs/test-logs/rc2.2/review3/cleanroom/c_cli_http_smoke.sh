#!/usr/bin/env bash
# Review 3 (c): install/startup smoke of the EXTRACTED archive, clean env, system python, stdlib only.
set -u
CR="$1"; PORT="$2"
W=$(mktemp -d /tmp/aq-r3c-XXXXXX)
PY="env -i PATH=/usr/bin:/bin HOME=$W /usr/bin/python3 -B"
cat > "$W/secretary.json" <<EOF
{"state_dir": "$W/state", "server": {"port": $PORT}, "transfers": {"mock_remote_dir": "$W/remote"}}
EOF
cd "$CR"
pass=0; fail=0
chk() { if [ "$2" = "$3" ]; then echo "PASS $1 ($2)"; pass=$((pass+1)); else echo "FAIL $1 (got '$2', want '$3')"; fail=$((fail+1)); fi; }
chk "version" "$($PY -m aqsec version)" "0.29.0-rc2.2"
$PY -m aqsec --config "$W/secretary.json" init > "$W/init.json"; chk "init exit" "$?" "0"
chk "init key_privacy.private" "$(python3 -c "import json;print(json.load(open('$W/init.json'))['key_privacy']['private'])")" "True"
$PY -m aqsec --config "$W/secretary.json" keys check > "$W/kc.json"; chk "keys check exit" "$?" "0"
$PY -m aqsec --config "$W/secretary.json" health > /dev/null; chk "health exit" "$?" "0"
$PY -m aqsec --config "$W/secretary.json" keys acl-plan --sid S-1-5-21-1-2-3-1001 > "$W/plan.json"; chk "acl-plan refuses POSIX path (exit 2, never executes)" "$?" "2"
$PY -m aqsec --config "$W/secretary.json" serve > "$W/serve.log" 2>&1 &
SP=$!
for i in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.2; done
TOK=$(cat "$W/state/operator.token")
chk "GET /api/state without token" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/api/state)" "401"
chk "GET /api/state with token" "$(curl -s -o /dev/null -w '%{http_code}' -H "X-AQ-Token: $TOK" http://127.0.0.1:$PORT/api/state)" "200"
chk "GET /api/memory/outbox" "$(curl -s -o /dev/null -w '%{http_code}' -H "X-AQ-Token: $TOK" http://127.0.0.1:$PORT/api/memory/outbox)" "200"
chk "desktop declares icon" "$(curl -s http://127.0.0.1:$PORT/ | grep -c 'rel="icon"')" "1"
chk "mobile declares icon" "$(curl -s http://127.0.0.1:$PORT/ui/mobile/index.html | grep -c 'rel="icon"')" "1"
chk "icon served" "$(curl -s -o /dev/null -w '%{http_code} %{content_type}' http://127.0.0.1:$PORT/ui/mobile/icon-192.png)" "200 image/png"
kill $SP; wait $SP 2>/dev/null
: > "$W/state/operator.token"   # truncate: ARENA-RC2-004 fail-closed check
timeout 30 $PY -m aqsec --config "$W/secretary.json" serve > "$W/serve2.log" 2>&1; chk "serve refuses empty token (exit 3)" "$?" "3"
chk "refusal message" "$(grep -c 'empty or truncated' "$W/serve2.log")" "1"
rm -rf "$W"
echo "RESULT pass=$pass fail=$fail"
