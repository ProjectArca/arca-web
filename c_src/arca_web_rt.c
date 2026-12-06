#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define ARCA_WEB_MAX_CHILDREN 32
#define ARCA_WEB_MAX_PARAMS   16
#define ARCA_WEB_MAX_BUCKETS  256

typedef struct RadixNode {
    char* segment;
    int is_param;
    char* param_name;
    int32_t handler_id;
    struct RadixNode* children[ARCA_WEB_MAX_CHILDREN];
    int child_count;
} RadixNode;

typedef struct {
    char key[64];
    double tokens;
    double last_ts;
} RateBucket;

static RadixNode* g_roots[6] = {0}; // GET, POST, PUT, DELETE, PATCH, OPTIONS
static RateBucket g_buckets[ARCA_WEB_MAX_BUCKETS];
static int g_bucket_count = 0;

static int method_index(const char* method) {
    if (!method) return 0;
    if (strcmp(method, "GET") == 0) return 0;
    if (strcmp(method, "POST") == 0) return 1;
    if (strcmp(method, "PUT") == 0) return 2;
    if (strcmp(method, "DELETE") == 0) return 3;
    if (strcmp(method, "PATCH") == 0) return 4;
    if (strcmp(method, "OPTIONS") == 0) return 5;
    return 0;
}

static RadixNode* create_node(const char* seg, int is_param, const char* param_name) {
    RadixNode* n = (RadixNode*)calloc(1, sizeof(RadixNode));
    n->segment = seg ? strdup(seg) : strdup("");
    n->is_param = is_param;
    n->param_name = param_name ? strdup(param_name) : NULL;
    n->handler_id = -1;
    return n;
}

int32_t arca_web_radix_insert(const char* method, const char* path, int32_t handler_id) {
    int midx = method_index(method);
    if (!g_roots[midx]) {
        g_roots[midx] = create_node("", 0, NULL);
    }
    RadixNode* cur = g_roots[midx];
    if (!path || strcmp(path, "/") == 0) {
        cur->handler_id = handler_id;
        return 0;
    }

    char* copy = strdup(path);
    char* p = copy;
    if (*p == '/') p++;

    char* tok = NULL;
    char* saveptr = NULL;
    tok = strtok_r(p, "/", &saveptr);
    while (tok) {
        int is_param = (tok[0] == ':');
        const char* pname = is_param ? (tok + 1) : NULL;
        RadixNode* found = NULL;
        for (int i = 0; i < cur->child_count; i++) {
            RadixNode* ch = cur->children[i];
            if ((is_param && ch->is_param) || (!is_param && strcmp(ch->segment, tok) == 0)) {
                found = ch;
                break;
            }
        }
        if (!found) {
            if (cur->child_count >= ARCA_WEB_MAX_CHILDREN) {
                free(copy);
                return -1;
            }
            found = create_node(tok, is_param, pname);
            cur->children[cur->child_count++] = found;
        }
        cur = found;
        tok = strtok_r(NULL, "/", &saveptr);
    }
    cur->handler_id = handler_id;
    free(copy);
    return 0;
}

int32_t arca_web_radix_match(const char* method, const char* path, char* out_param_val, size_t out_cap) {
    int midx = method_index(method);
    RadixNode* cur = g_roots[midx];
    if (!cur) return -1;
    if (!path || strcmp(path, "/") == 0) return cur->handler_id;

    if (out_param_val && out_cap > 0) out_param_val[0] = '\0';

    char* copy = strdup(path);
    char* qmark = strchr(copy, '?');
    if (qmark) *qmark = '\0';

    char* p = copy;
    if (*p == '/') p++;
    char* saveptr = NULL;
    char* tok = strtok_r(p, "/", &saveptr);
    while (tok) {
        RadixNode* exact = NULL;
        RadixNode* param = NULL;
        for (int i = 0; i < cur->child_count; i++) {
            RadixNode* ch = cur->children[i];
            if (!ch->is_param && strcmp(ch->segment, tok) == 0) {
                exact = ch;
                break;
            } else if (ch->is_param && !param) {
                param = ch;
            }
        }
        if (exact) {
            cur = exact;
        } else if (param) {
            if (out_param_val && out_cap > 0) {
                snprintf(out_param_val, out_cap, "%s", tok);
            }
            cur = param;
        } else {
            free(copy);
            return -1;
        }
        tok = strtok_r(NULL, "/", &saveptr);
    }
    int32_t res = cur->handler_id;
    free(copy);
    return res;
}

int32_t arca_web_radix_lookup(const char* method, const char* path) {
    return arca_web_radix_match(method, path, NULL, 0);
}

const char* arca_web_query_get(const char* url, const char* key) {
    static __thread char val_buf[512];
    val_buf[0] = '\0';
    if (!url || !key) return "";
    const char* q = strchr(url, '?');
    if (!q) return "";
    q++;
    size_t klen = strlen(key);
    while (*q) {
        const char* amp = strchr(q, '&');
        size_t pair_len = amp ? (size_t)(amp - q) : strlen(q);
        const char* eq = memchr(q, '=', pair_len);
        if (eq) {
            size_t cur_klen = (size_t)(eq - q);
            if (cur_klen == klen && strncmp(q, key, klen) == 0) {
                size_t vlen = pair_len - cur_klen - 1;
                if (vlen >= sizeof(val_buf)) vlen = sizeof(val_buf) - 1;
                memcpy(val_buf, eq + 1, vlen);
                val_buf[vlen] = '\0';
                return val_buf;
            }
        }
        if (!amp) break;
        q = amp + 1;
    }
    return "";
}

int32_t arca_web_rate_limit_allow(const char* client_key, int32_t capacity, int32_t refill_per_sec) {
    if (!client_key || capacity <= 0) return 1;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    double now = (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;

    RateBucket* b = NULL;
    for (int i = 0; i < g_bucket_count; i++) {
        if (strcmp(g_buckets[i].key, client_key) == 0) {
            b = &g_buckets[i];
            break;
        }
    }
    if (!b) {
        if (g_bucket_count < ARCA_WEB_MAX_BUCKETS) {
            b = &g_buckets[g_bucket_count++];
        } else {
            b = &g_buckets[0];
        }
        snprintf(b->key, sizeof(b->key), "%s", client_key);
        b->tokens = (double)capacity;
        b->last_ts = now;
    }
    double elapsed = now - b->last_ts;
    if (elapsed > 0) {
        b->tokens += elapsed * (double)refill_per_sec;
        if (b->tokens > (double)capacity) b->tokens = (double)capacity;
        b->last_ts = now;
    }
    if (b->tokens >= 1.0) {
        b->tokens -= 1.0;
        return 1;
    }
    return 0;
}

const char* arca_web_mime_type(const char* path) {
    if (!path) return "application/octet-stream";
    const char* dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".js") == 0 || strcmp(dot, ".mjs") == 0) return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".css") == 0) return "text/css; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json";
    if (strcmp(dot, ".svg") == 0) return "image/svg+xml";
    if (strcmp(dot, ".png") == 0) return "image/png";
    if (strcmp(dot, ".wasm") == 0) return "application/wasm";
    return "application/octet-stream";
}

int32_t arca_web_chunked_write(int32_t fd, const char* data, size_t len) {
    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "%zx\r\n", len);
    if (write(fd, hdr, (size_t)hlen) < 0) return -1;
    if (len > 0 && write(fd, data, len) < 0) return -1;
    if (write(fd, "\r\n", 2) < 0) return -1;
    return 0;
}

int32_t arca_web_chunked_end(int32_t fd) {
    return write(fd, "0\r\n\r\n", 5) == 5 ? 0 : -1;
}
