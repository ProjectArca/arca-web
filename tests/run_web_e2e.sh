#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT_ROOT="$(cd "$ROOT_DIR/../.." && pwd)"
ARCA_CLI="${ARCA_CLI:-$PROJECT_ROOT/arca/target/debug/arca-cli}"
APP_DIR="$ROOT_DIR/tests/e2e_app"
BUILD_TMP="/tmp/arca_web_e2e_build"
rm -rf "$BUILD_TMP"

echo "=== 1. Verifying 0 extern fn in user app & checking types ==="
ext_count=$(grep -c "extern fn" "$APP_DIR/src/main.arca" || true)
test "$ext_count" = "0"
"$ARCA_CLI" check "$APP_DIR/src/main.arca"

echo "=== 2. Building arca-web E2E app with --embed-dir ==="
(cd "$PROJECT_ROOT/arca" && ARCA_BUILD_DIR="$BUILD_TMP" "$ARCA_CLI" build "$APP_DIR/src/main.arca" --embed-dir="$APP_DIR/dist")

PORT=19181
WEB_E2E_PORT="$PORT" "$BUILD_TMP/output" > /tmp/arca_web_e2e.log 2>&1 &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true; rm -rf "$BUILD_TMP"' EXIT
sleep 0.5

BASE="http://127.0.0.1:$PORT"

echo "=== 3. Testing Radix Router (:param, *wildcard, group, 405, 404) & JSON ==="
curl -sf "$BASE/health" | grep -q '"status":"ok"'
test "$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/v1/users/42")" = "401"
curl -sf "$BASE/api/v1/users/42" -H "Authorization: Bearer secret-token" | grep -q '"id":"42"'
curl -sf -X POST "$BASE/api/v1/users" -H "Authorization: Bearer secret-token" \
  -d '{"name":"Budi","age":29}' | grep -q '"created":"Budi","age":29'
curl -sf "$BASE/files/docs/2026/spec.pdf" | grep -q '"wildcard":"docs/2026/spec.pdf"'
test "$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "$BASE/health")" = "405"
test "$(curl -s -o /dev/null -w "%{http_code}" "$BASE/nope")" = "404"

echo "=== 4. Testing CORS OPTIONS preflight & Rate Limiter (429) ==="
test "$(curl -s -o /dev/null -w "%{http_code}" -X OPTIONS "$BASE/api/v1/users")" = "204"
curl -sf "$BASE/limited" -H "X-Client-Id: c1" | grep -q '"allowed":true'
curl -sf "$BASE/limited" -H "X-Client-Id: c1" | grep -q '"allowed":true'
test "$(curl -s -o /dev/null -w "%{http_code}" "$BASE/limited" -H "X-Client-Id: c1")" = "429"
curl -sf "$BASE/limited" -H "X-Client-Id: c2" | grep -q '"allowed":true'

echo "=== 5. Testing SSE Streaming & --embed-dir Static Serving ==="
SSE_OUT=$(curl -sf -N --max-time 3 "$BASE/events")
echo "$SSE_OUT" | grep -q 'event: tick'
echo "$SSE_OUT" | grep -q 'data: \[DONE\]'
curl -sf "$BASE/embedded" | grep -q 'Embedded Arca Web'

echo "PASS: All libs/arca-web E2E tests verified (0 extern fn)!"
