/* RFC 6455 WebSocket upgrade handshake & framing for arca-web. */
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
#include "http_server.h"

#define WS_MAGIC "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_MAX_CONNS 1024

typedef struct {
    int in_use;
    int fd;
    int closed;
    int32_t last_opcode;
} ArcaWsSlot;

static ArcaWsSlot g_ws_slots[WS_MAX_CONNS];
static pthread_mutex_t g_ws_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local char g_ws_err[256] = "";

const char* arca_ws_last_error(void) { return g_ws_err; }

static uint32_t rotl32(uint32_t v, int bits) { return (v << bits) | (v >> (32 - bits)); }

static void ws_sha1(const uint8_t* data, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    size_t padded_len = ((len + 8) / 64 + 1) * 64;
    uint8_t* buf = (uint8_t*)calloc(1, padded_len);
    if (!buf) return;
    memcpy(buf, data, len);
    buf[len] = 0x80;
    uint64_t bit_len = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++) buf[padded_len - 1 - i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFu);

    for (size_t off = 0; off < padded_len; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)buf[off + i * 4] << 24) | ((uint32_t)buf[off + i * 4 + 1] << 16)
                 | ((uint32_t)buf[off + i * 4 + 2] << 8) | (uint32_t)buf[off + i * 4 + 3];
        }
        for (int i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            uint32_t tmp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(buf);
    uint32_t hs[5] = { h0, h1, h2, h3, h4 };
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(hs[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(hs[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(hs[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(hs[i]);
    }
}

static void ws_base64(const uint8_t* in, size_t len, char* out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t j = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b0 = in[i];
        uint32_t b1 = (i + 1 < len) ? in[i + 1] : 0;
        uint32_t b2 = (i + 2 < len) ? in[i + 2] : 0;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out[j++] = T[(triple >> 18) & 0x3F];
        out[j++] = T[(triple >> 12) & 0x3F];
        out[j++] = (i + 1 < len) ? T[(triple >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < len) ? T[triple & 0x3F] : '=';
    }
    out[j] = '\0';
}

static int ws_send_exact(int fd, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { fd, POLLOUT, 0 };
            if (poll(&pfd, 1, 5000) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int ws_recv_exact(int fd, uint8_t* buf, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n > 0) { got += (size_t)n; continue; }
        if (n == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd pfd = { fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int ws_send_frame_fd(int fd, uint8_t opcode, const uint8_t* data, size_t len) {
    uint8_t hdr[10];
    size_t hlen = 2;
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len <= 125) {
        hdr[1] = (uint8_t)len;
    } else if (len <= 65535) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[3] = (uint8_t)(len & 0xFFu);
        hlen = 4;
    } else {
        hdr[1] = 127;
        uint64_t l64 = (uint64_t)len;
        for (int i = 0; i < 8; i++) hdr[2 + i] = (uint8_t)((l64 >> ((7 - i) * 8)) & 0xFFu);
        hlen = 10;
    }
    if (ws_send_exact(fd, hdr, hlen) != 0) return -1;
    if (len > 0 && ws_send_exact(fd, data, len) != 0) return -1;
    return 0;
}

int64_t arca_ws_upgrade(int64_t req_h) {
    g_ws_err[0] = '\0';
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || r->fd < 0) {
        snprintf(g_ws_err, sizeof(g_ws_err), "invalid HTTP request or closed socket");
        return 0;
    }
    const char* upg = arca_web_req_header(req_h, "Upgrade");
    const char* key = arca_web_req_header(req_h, "Sec-WebSocket-Key");
    if (!upg[0] || strcasecmp(upg, "websocket") != 0 || !key[0]) {
        arca_web_reply(req_h, 400, "text/plain", "Expected WebSocket Upgrade");
        snprintf(g_ws_err, sizeof(g_ws_err), "missing WebSocket upgrade headers");
        return 0;
    }

    char concat[256];
    snprintf(concat, sizeof(concat), "%s%s", key, WS_MAGIC);
    uint8_t sha[20];
    ws_sha1((const uint8_t*)concat, strlen(concat), sha);
    char accept_key[64];
    ws_base64(sha, 20, accept_key);

    char resp[512];
    int rlen = snprintf(resp, sizeof(resp),
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: %s\r\n\r\n",
                        accept_key);
    if (rlen <= 0 || ws_send_exact(r->fd, (const uint8_t*)resp, (size_t)rlen) != 0) {
        snprintf(g_ws_err, sizeof(g_ws_err), "failed writing 101 Switching Protocols");
        return 0;
    }

    int fd = r->fd;
    r->fd = -1;
    r->keep_alive = false;
    r->handled = 1;
    r->last_status = 101;

    pthread_mutex_lock(&g_ws_mu);
    int64_t handle = 0;
    for (int i = 0; i < WS_MAX_CONNS; i++) {
        if (!g_ws_slots[i].in_use) {
            g_ws_slots[i].in_use = 1;
            g_ws_slots[i].fd = fd;
            g_ws_slots[i].closed = 0;
            g_ws_slots[i].last_opcode = 0;
            handle = (int64_t)(i + 1);
            break;
        }
    }
    pthread_mutex_unlock(&g_ws_mu);
    if (handle == 0) {
        close(fd);
        snprintf(g_ws_err, sizeof(g_ws_err), "too many open WebSocket connections");
    }
    return handle;
}

static ArcaWsSlot* get_ws_slot(int64_t h) {
    if (h <= 0 || h > WS_MAX_CONNS) return NULL;
    ArcaWsSlot* s = &g_ws_slots[h - 1];
    return (s->in_use && !s->closed) ? s : NULL;
}

int32_t arca_ws_last_opcode(int64_t ws_h) {
    if (ws_h <= 0 || ws_h > WS_MAX_CONNS) return 0;
    return g_ws_slots[ws_h - 1].last_opcode;
}

int32_t arca_ws_is_closed(int64_t ws_h) {
    if (ws_h <= 0 || ws_h > WS_MAX_CONNS) return 1;
    ArcaWsSlot* s = &g_ws_slots[ws_h - 1];
    return (!s->in_use || s->closed) ? 1 : 0;
}

int32_t arca_ws_send(int64_t ws_h, const char* msg) {
    ArcaWsSlot* s = get_ws_slot(ws_h);
    if (!s || !msg) return -1;
    return ws_send_frame_fd(s->fd, 0x1, (const uint8_t*)msg, strlen(msg));
}

int32_t arca_ws_send_binary(int64_t ws_h, const char* data, int64_t len) {
    ArcaWsSlot* s = get_ws_slot(ws_h);
    if (!s || !data || len < 0) return -1;
    return ws_send_frame_fd(s->fd, 0x2, (const uint8_t*)data, (size_t)len);
}

void arca_ws_close(int64_t ws_h) {
    if (ws_h <= 0 || ws_h > WS_MAX_CONNS) return;
    pthread_mutex_lock(&g_ws_mu);
    ArcaWsSlot* s = &g_ws_slots[ws_h - 1];
    if (s->in_use && !s->closed) {
        if (s->fd >= 0) {
            ws_send_frame_fd(s->fd, 0x8, NULL, 0);
            close(s->fd);
            s->fd = -1;
        }
        s->closed = 1;
        s->in_use = 0;
    }
    pthread_mutex_unlock(&g_ws_mu);
}

const char* arca_ws_recv(int64_t ws_h) {
    ArcaWsSlot* s = get_ws_slot(ws_h);
    if (!s || s->fd < 0) return "";

    for (;;) {
        uint8_t b[2];
        if (ws_recv_exact(s->fd, b, 2, 15000) != 0) {
            arca_ws_close(ws_h);
            return "";
        }
        uint8_t opcode = b[0] & 0x0Fu;
        int masked = (b[1] & 0x80u) != 0;
        uint64_t plen = b[1] & 0x7Fu;
        if (plen == 126) {
            uint8_t ext[2];
            if (ws_recv_exact(s->fd, ext, 2, 5000) != 0) { arca_ws_close(ws_h); return ""; }
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            if (ws_recv_exact(s->fd, ext, 8, 5000) != 0) { arca_ws_close(ws_h); return ""; }
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
        }
        if (plen > 16u * 1024u * 1024u) { arca_ws_close(ws_h); return ""; }

        uint8_t mask[4] = {0, 0, 0, 0};
        if (masked && ws_recv_exact(s->fd, mask, 4, 5000) != 0) {
            arca_ws_close(ws_h);
            return "";
        }
        char* payload = (char*)malloc((size_t)plen + 1);
        if (!payload) { arca_ws_close(ws_h); return ""; }
        if (plen > 0 && ws_recv_exact(s->fd, (uint8_t*)payload, (size_t)plen, 15000) != 0) {
            free(payload);
            arca_ws_close(ws_h);
            return "";
        }
        if (masked) {
            for (uint64_t i = 0; i < plen; i++) payload[i] = (char)((uint8_t)payload[i] ^ mask[i & 3]);
        }
        payload[plen] = '\0';
        s->last_opcode = (int32_t)opcode;

        if (opcode == 0x9) {
            ws_send_frame_fd(s->fd, 0xA, (const uint8_t*)payload, (size_t)plen);
            free(payload);
            continue;
        }
        if (opcode == 0xA) {
            free(payload);
            continue;
        }
        if (opcode == 0x8) {
            free(payload);
            arca_ws_close(ws_h);
            return "";
        }
        return payload;
    }
}
