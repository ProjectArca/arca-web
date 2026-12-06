/* Rate limiter, server SSE streaming, embedded assets, context state, JSON builder. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include "http_server.h"

#define ARCA_RL_SLOTS 1024

typedef struct {
    char key[128];
    int32_t count;
    int64_t window_start_ms;
    int used;
} RateSlot;

typedef struct {
    int32_t max_req;
    int64_t window_ms;
    RateSlot slots[ARCA_RL_SLOTS];
    pthread_mutex_t lock;
} ArcaRateLimiter;

int64_t arca_web_rl_create(int32_t max_req, int64_t window_ms) {
    ArcaRateLimiter* rl = (ArcaRateLimiter*)calloc(1, sizeof(ArcaRateLimiter));
    if (!rl) return 0;
    rl->max_req = max_req > 0 ? max_req : 60;
    rl->window_ms = window_ms > 0 ? window_ms : 60000;
    pthread_mutex_init(&rl->lock, NULL);
    return (int64_t)(intptr_t)rl;
}

static RateSlot* rl_find_or_alloc(ArcaRateLimiter* rl, const char* key, int64_t now) {
    RateSlot* free_slot = NULL;
    RateSlot* expired_slot = NULL;
    for (int i = 0; i < ARCA_RL_SLOTS; i++) {
        RateSlot* s = &rl->slots[i];
        if (s->used && strcmp(s->key, key) == 0) return s;
        if (!s->used && !free_slot) free_slot = s;
        if (s->used && (now - s->window_start_ms >= rl->window_ms) && !expired_slot) expired_slot = s;
    }
    RateSlot* chosen = free_slot ? free_slot : (expired_slot ? expired_slot : &rl->slots[0]);
    snprintf(chosen->key, sizeof(chosen->key), "%s", key);
    chosen->count = 0;
    chosen->window_start_ms = now;
    chosen->used = 1;
    return chosen;
}

int32_t arca_web_rl_allow(int64_t rl_h, const char* key) {
    ArcaRateLimiter* rl = (ArcaRateLimiter*)(intptr_t)rl_h;
    if (!rl) return 1;
    const char* k = (key && key[0]) ? key : "default";
    int64_t now = arca_web_now_ms();
    pthread_mutex_lock(&rl->lock);
    RateSlot* s = rl_find_or_alloc(rl, k, now);
    if (now - s->window_start_ms >= rl->window_ms) {
        s->count = 0;
        s->window_start_ms = now;
    }
    int allowed = (s->count < rl->max_req) ? 1 : 0;
    if (allowed) s->count++;
    pthread_mutex_unlock(&rl->lock);
    return allowed;
}

int32_t arca_web_rl_remaining(int64_t rl_h, const char* key) {
    ArcaRateLimiter* rl = (ArcaRateLimiter*)(intptr_t)rl_h;
    if (!rl) return 0;
    const char* k = (key && key[0]) ? key : "default";
    int64_t now = arca_web_now_ms();
    pthread_mutex_lock(&rl->lock);
    RateSlot* s = rl_find_or_alloc(rl, k, now);
    if (now - s->window_start_ms >= rl->window_ms) {
        s->count = 0;
        s->window_start_ms = now;
    }
    int32_t rem = rl->max_req - s->count;
    pthread_mutex_unlock(&rl->lock);
    return rem > 0 ? rem : 0;
}

void arca_web_rl_free(int64_t rl_h) {
    ArcaRateLimiter* rl = (ArcaRateLimiter*)(intptr_t)rl_h;
    if (!rl) return;
    pthread_mutex_destroy(&rl->lock);
    free(rl);
}

static int sse_write_all(int fd, const char* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) usleep(50);
        else return -1;
    }
    return 0;
}

int32_t arca_web_sse_begin(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || r->fd < 0) return -1;
    r->keep_alive = false;
    r->handled = 1;
    r->last_status = 200;
    const char* hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Connection: close\r\n\r\n";
    return sse_write_all(r->fd, hdr, strlen(hdr));
}

int32_t arca_web_sse_send(int64_t req_h, const char* event, const char* data) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || r->fd < 0) return -1;
    const char* d = data ? data : "";
    int needed = (event && event[0])
        ? snprintf(NULL, 0, "event: %s\ndata: %s\n\n", event, d)
        : snprintf(NULL, 0, "data: %s\n\n", d);
    if (needed <= 0) return -1;
    char* buf = (char*)malloc((size_t)needed + 1);
    if (!buf) return -1;
    if (event && event[0]) snprintf(buf, (size_t)needed + 1, "event: %s\ndata: %s\n\n", event, d);
    else snprintf(buf, (size_t)needed + 1, "data: %s\n\n", d);
    int rc = sse_write_all(r->fd, buf, (size_t)needed);
    free(buf);
    return rc;
}

int32_t arca_web_sse_close(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r) return -1;
    if (r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
    r->handled = 1;
    arca_request_arena_reset();
    return 0;
}

__attribute__((weak)) const unsigned char* arca_embedded_asset(const char* path, size_t* out_len) {
    (void)path;
    if (out_len) *out_len = 0;
    return NULL;
}

int32_t arca_web_reply_embedded(int64_t req_h, const char* path) {
    if (!path) return -1;
    size_t len = 0;
    const unsigned char* data = arca_embedded_asset(path, &len);
    if (!data) return -1;
    return arca_web_reply_bytes(req_h, 200, arca_web_mime_type(path), "", data, len);
}

int32_t arca_web_req_is_handled(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? r->handled : 0;
}

int32_t arca_web_req_last_status(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? r->last_status : 0;
}

void arca_web_req_mark_handled(int64_t req_h, int32_t status) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (r) {
        r->handled = 1;
        r->last_status = status;
    }
}

void arca_web_req_add_header(int64_t req_h, const char* line) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !line || !line[0]) return;
    size_t cur = strlen(r->extra_headers);
    size_t rem = sizeof(r->extra_headers) - cur;
    if (rem > strlen(line) + 3) {
        snprintf(r->extra_headers + cur, rem, "%s\r\n", line);
    }
}

const char* arca_web_arena_str(const char* s) {
    void* arena = arca_request_arena();
    if (!arena || !s) return s ? s : "";
    char* copy = arca_arena_strdup(arena, s);
    return copy ? copy : "";
}

int64_t arca_web_arena(void) {
    return (int64_t)(intptr_t)arca_request_arena();
}

void arca_web_arena_reset(void) {
    arca_request_arena_reset();
}

typedef struct {
    char* buf;
    size_t len;
    size_t cap;
    int first;
} ArcaJsonBuf;

static void jb_append(ArcaJsonBuf* jb, const char* s, size_t n) {
    if (jb->len + n + 4 >= jb->cap) {
        size_t next = (jb->cap + n + 64) * 2;
        char* grown = (char*)realloc(jb->buf, next);
        if (!grown) return;
        jb->buf = grown;
        jb->cap = next;
    }
    memcpy(jb->buf + jb->len, s, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

int64_t arca_web_json_buf_new(void) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)calloc(1, sizeof(ArcaJsonBuf));
    if (!jb) return 0;
    jb->cap = 256;
    jb->buf = (char*)malloc(jb->cap);
    if (!jb->buf) { free(jb); return 0; }
    jb->buf[0] = '{';
    jb->buf[1] = '\0';
    jb->len = 1;
    jb->first = 1;
    return (int64_t)(intptr_t)jb;
}

static void jb_key(ArcaJsonBuf* jb, const char* key) {
    if (!jb->first) jb_append(jb, ",", 1);
    jb->first = 0;
    const char* ek = arca_web_json_escape(key ? key : "");
    jb_append(jb, "\"", 1);
    jb_append(jb, ek, strlen(ek));
    jb_append(jb, "\":", 2);
}

void arca_web_json_buf_str(int64_t jb_h, const char* key, const char* val) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)(intptr_t)jb_h;
    if (!jb) return;
    jb_key(jb, key);
    const char* ev = arca_web_json_escape(val ? val : "");
    jb_append(jb, "\"", 1);
    jb_append(jb, ev, strlen(ev));
    jb_append(jb, "\"", 1);
}

void arca_web_json_buf_i64(int64_t jb_h, const char* key, int64_t val) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)(intptr_t)jb_h;
    if (!jb) return;
    jb_key(jb, key);
    char num[32];
    int n = snprintf(num, sizeof(num), "%lld", (long long)val);
    if (n > 0) jb_append(jb, num, (size_t)n);
}

void arca_web_json_buf_bool(int64_t jb_h, const char* key, int32_t val) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)(intptr_t)jb_h;
    if (!jb) return;
    jb_key(jb, key);
    if (val) jb_append(jb, "true", 4);
    else jb_append(jb, "false", 5);
}

void arca_web_json_buf_raw(int64_t jb_h, const char* key, const char* raw_json) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)(intptr_t)jb_h;
    if (!jb) return;
    jb_key(jb, key);
    const char* r = (raw_json && raw_json[0]) ? raw_json : "null";
    jb_append(jb, r, strlen(r));
}

const char* arca_web_json_buf_finish(int64_t jb_h) {
    ArcaJsonBuf* jb = (ArcaJsonBuf*)(intptr_t)jb_h;
    if (!jb) return "{}";
    jb_append(jb, "}", 1);
    const char* copy = arca_web_arena_str(jb->buf);
    free(jb->buf);
    free(jb);
    return copy;
}
