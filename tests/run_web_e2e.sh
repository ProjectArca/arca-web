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
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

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

echo "=== 6. Testing RFC 6455 WebSocket Handshake, Ping/Pong & Echo ==="
python3 - "$PORT" <<'PY'
import base64, hashlib, os, socket, struct, sys

port = int(sys.argv[1])
key_bytes = os.urandom(16)
key = base64.b64encode(key_bytes).decode()
expected_accept = base64.b64encode(
    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
).decode()

def send_client_frame(sock, opcode, payload: bytes):
    mask = os.urandom(4)
    plen = len(payload)
    hdr = bytearray([0x80 | opcode])
    if plen <= 125:
        hdr.append(0x80 | plen)
    elif plen <= 65535:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", plen))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", plen))
    masked = bytes(payload[i] ^ mask[i & 3] for i in range(plen))
    sock.sendall(bytes(hdr) + mask + masked)

def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        assert chunk, "unexpected EOF"
        out.extend(chunk)
    return bytes(out)

def recv_server_frame(sock):
    b = recv_exact(sock, 2)
    opcode = b[0] & 0x0F
    plen = b[1] & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", recv_exact(sock, 8))[0]
    data = recv_exact(sock, plen) if plen else b""
    return opcode, data

with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    req = (
        f"GET /ws HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    s.sendall(req)
    raw = b""
    while b"\r\n\r\n" not in raw:
        raw += s.recv(1024)
    head = raw.decode(errors="replace")
    assert "101 Switching Protocols" in head, head
    assert f"Sec-WebSocket-Accept: {expected_accept}" in head, head

    # Ping -> automatic Pong
    send_client_frame(s, 0x9, b"hb")
    op, data = recv_server_frame(s)
    assert op == 0xA and data == b"hb", (op, data)

    # Text frame -> Echo response
    send_client_frame(s, 0x1, b"hello arca ws")
    op, data = recv_server_frame(s)
    assert op == 0x1 and data == b"echo:hello arca ws", (op, data)

    # Close handshake
    send_client_frame(s, 0x8, b"")
    op, _ = recv_server_frame(s)
    assert op == 0x8, op

print("WebSocket RFC 6455 handshake, ping/pong, text echo, and close OK")
PY

echo "PASS: All libs/arca-web E2E tests verified (0 extern fn)!"
