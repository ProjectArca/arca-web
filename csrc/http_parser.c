#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include "http_server.h"


int32_t arca_web_parse_http(const char* raw, size_t raw_len, ArcaParsedRequest* out) {
    if (!raw || !out || raw_len == 0) return -1;
    memset(out, 0, sizeof(*out));

    const char* line_end = strstr(raw, "\r\n");
    if (!line_end) return -1;

    // Parse "METHOD /path?query HTTP/1.1"
    const char* sp1 = memchr(raw, ' ', (size_t)(line_end - raw));
    if (!sp1) return -1;
    size_t mlen = (size_t)(sp1 - raw);
    if (mlen >= sizeof(out->method)) mlen = sizeof(out->method) - 1;
    memcpy(out->method, raw, mlen);

    const char* uri_start = sp1 + 1;
    const char* sp2 = memchr(uri_start, ' ', (size_t)(line_end - uri_start));
    size_t ulen = sp2 ? (size_t)(sp2 - uri_start) : (size_t)(line_end - uri_start);
    if (ulen >= sizeof(out->url)) ulen = sizeof(out->url) - 1;
    memcpy(out->url, uri_start, ulen);

    const char* qmark = strchr(out->url, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - out->url);
        if (plen >= sizeof(out->path)) plen = sizeof(out->path) - 1;
        memcpy(out->path, out->url, plen);
        snprintf(out->query, sizeof(out->query), "%s", qmark + 1);
    } else {
        snprintf(out->path, sizeof(out->path), "%s", out->url);
    }

    const char* hdr_end = strstr(raw, "\r\n\r\n");
    if (hdr_end) {
        const char* cl = strcasestr(raw, "Content-Length:");
        if (cl && cl < hdr_end) {
            out->content_length = (size_t)strtoull(cl + 15, NULL, 10);
        }
        out->body = hdr_end + 4;
        size_t avail = raw_len - (size_t)(out->body - raw);
        out->body_len = (out->content_length > 0 && out->content_length <= avail) ? out->content_length : avail;
    }
    return 0;
}

/* Eight buffers take turns, so values read one after another
 * (`?a=1&b=2`) do not overwrite each other. */
#define ARCA_QUERY_SLOTS 8

const char* arca_web_query_get(const char* url, const char* key) {
    static __thread char slots[ARCA_QUERY_SLOTS][2048];
    static __thread size_t next = 0;
    char* val_buf = slots[next];
    next = (next + 1) % ARCA_QUERY_SLOTS;
    val_buf[0] = '\0';
    if (!url || !key) return val_buf;
    const char* q = strchr(url, '?');
    if (!q) return val_buf;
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
                if (vlen >= sizeof(slots[0])) vlen = sizeof(slots[0]) - 1;
                memcpy(val_buf, eq + 1, vlen);
                val_buf[vlen] = '\0';
                return val_buf;
            }
        }
        if (!amp) break;
        q = amp + 1;
    }
    return val_buf;
}
