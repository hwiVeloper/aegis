#!/usr/bin/env bash
# Demo attack scenarios against a running demo app. Prints a tally of HTTP status codes per scenario.
#   BASE_URL=http://localhost:8080 bash attack.sh
BASE_URL="${BASE_URL:-http://localhost:8080}"
RUN_ID="$(date +%s)$RANDOM"
APP_UA="DemoApp/1.0 okhttp/4.12"

tally() { sort | uniq -c | awk '{printf "  HTTP %s : %s\n", $2, $1}'; }

# sleeps until the next second boundary + 50ms so a 1-second window is not split by a burst
align() {
  local ms w
  ms=$(date +%3N)
  w=$((1050 - 10#$ms))
  sleep "$((w / 1000)).$(printf '%03d' $((w % 1000)))"
}


echo "== 1) legitimate app headers, 15 requests in one second, 4 rounds (R01: 10 per second)"
DEV="attack-burst-$RUN_ID"
for round in 1 2 3 4; do
  align
  urls=(); for i in $(seq 1 15); do urls+=(-o /dev/null "$BASE_URL/api/accounts"); done
  codes=$(curl -s -w '%{http_code}\n' \
    -H "X-App-Version: 1.0.0" -H "X-Device-Os: ANDROID" -H "X-Os-Version: 14" \
    -H "X-Device-Id: $DEV" -H "User-Agent: $APP_UA" "${urls[@]}")
  echo "$codes" | tr '\n' ' ' | sed 's/^/  round '"$round"': /'; echo
  all1="$all1
$codes"
done
echo "$all1" | grep -v '^$' | tally

echo "== 2) no app headers, curl user agent (R07)"
for i in $(seq 1 5); do curl -s -o /dev/null -w '%{http_code}\n' "$BASE_URL/api/accounts"; done | tally

echo "== 3) account enumeration /api/accounts/1..150 at 8 req/s, ~19s (stays under R01; R05 is MONITOR in the demo, so 200 + events)"
DEV3="attack-enum-$RUN_ID"
urls=(); for i in $(seq 1 150); do urls+=(-o /dev/null "$BASE_URL/api/accounts/$i"); done
curl -s --rate 8/s -w '%{http_code}\n' \
  -H "X-App-Version: 1.0.0" -H "X-Device-Os: ANDROID" -H "X-Os-Version: 14" \
  -H "X-Device-Id: $DEV3" -H "X-Test-Encrypted-Ci: attack-ci-$RUN_ID" -H "User-Agent: $APP_UA" "${urls[@]}" | tally

echo
echo "Events:  curl -H 'X-Admin-Api-Key: demo-admin-key' -H 'X-Operator-Id: tester' $BASE_URL/internal/detection/events"
