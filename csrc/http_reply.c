/* Replies and string helpers of arca-web. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include "http_server.h"

const char* arca_web_mime_type(const char* path) {
    if (!path) return "application/octet-stream";
    const char* dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0 || strcmp(dot, ".htm") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".js") == 0) return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".css") == 0) return "text/css; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json";
    if (strcmp(dot, ".txt") == 0) return "text/plain; charset=utf-8";
    if (strcmp(dot, ".svg") == 0) return "image/svg+xml";
    if (strcmp(dot, ".png") == 0) return "image/png";
    if (strcmp(dot, ".jpg") == 0 || strcmp(dot, ".jpeg") == 0) return "image/jpeg";
    if (strcmp(dot, ".gif") == 0) return "image/gif";
    if (strcmp(dot, ".ico") == 0) return "image/x-icon";
    if (strcmp(dot, ".pdf") == 0) return "application/pdf";
    if (strcmp(dot, ".xml") == 0) return "application/xml";
    if (strcmp(dot, ".wasm") == 0) return "application/wasm";
    return "application/octet-stream";
}

static int64_t web_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Sends everything, or gives up when the client stops reading. */
static void web_send_all(int fd, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    int64_t idle_since = web_now_ms();
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            idle_since = web_now_ms();
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (web_now_ms() - idle_since > ARCA_WEB_SEND_TIMEOUT_MS) break;
            usleep(50);
        } else {
            break;
        }
    }
}

static const char* web_status_text(int s) {
    switch (s) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 415: return "Unsupported Media Type";
        case 416: return "Range Not Satisfiable";
        case 422: return "Unprocessable Content";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return s >= 400 ? "Error" : "OK";
    }
}

/*
 * Formats the status line and headers into memory of the right size, so a
 * long content type or header block is never truncated (a fixed buffer would
 * also be sent with its untruncated length).
 */
static uint8_t* web_format_head(size_t* out_len, int status, const char* content_type,
                                size_t content_length, const char* extra_headers, bool keep_alive) {
    const char* cors =
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Range\r\n";
    const char* fmt =
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "%s"
        "%s"
        "Connection: %s\r\n\r\n";
    int needed = snprintf(NULL, 0, fmt, status, web_status_text(status),
                          content_type ? content_type : "application/json", content_length, cors,
                          extra_headers ? extra_headers : "", keep_alive ? "keep-alive" : "close");
    if (needed < 0) return NULL;
    uint8_t* head = (uint8_t*)malloc((size_t)needed + 1);
    if (!head) return NULL;
    snprintf((char*)head, (size_t)needed + 1, fmt, status, web_status_text(status),
             content_type ? content_type : "application/json", content_length, cors,
             extra_headers ? extra_headers : "", keep_alive ? "keep-alive" : "close");
    *out_len = (size_t)needed;
    return head;
}

static void web_finish(ArcaWebRequest* r, int32_t status) {
    r->handled = 1;
    r->last_status = status;
    if (!r->keep_alive && r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
}

static int has_crlf(const char* s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (*s == '\r' || *s == '\n') return 1;
    }
    return 0;
}

int32_t arca_web_reply_bytes(int64_t req_h, int32_t status, const char* content_type,
                             const char* extra_headers, const uint8_t* data, size_t len) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || r->fd < 0) return -1;
    if (content_type && has_crlf(content_type)) content_type = "application/octet-stream";
    char combined[4096];
    combined[0] = '\0';
    if (r->extra_headers[0] && extra_headers && extra_headers[0]) {
        snprintf(combined, sizeof(combined), "%s%s", r->extra_headers, extra_headers);
    } else if (r->extra_headers[0]) {
        snprintf(combined, sizeof(combined), "%s", r->extra_headers);
    } else if (extra_headers && extra_headers[0]) {
        snprintf(combined, sizeof(combined), "%s", extra_headers);
    }

    uint8_t fast_buf[4096];
    const char* cors =
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Range\r\n";
    int hlen = snprintf((char*)fast_buf, sizeof(fast_buf),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "%s%sConnection: %s\r\n\r\n",
                        status, web_status_text(status),
                        content_type ? content_type : "application/json", len, cors, combined,
                        r->keep_alive ? "keep-alive" : "close");
    if (hlen > 0 && (size_t)hlen < sizeof(fast_buf) && (size_t)hlen + len <= sizeof(fast_buf)) {
        if (data && len > 0) memcpy(fast_buf + hlen, data, len);
        web_send_all(r->fd, fast_buf, (size_t)hlen + len);
        web_finish(r, status);
        return 0;
    }

    size_t heap_hlen = 0;
    uint8_t* head = web_format_head(&heap_hlen, status, content_type, len, combined, r->keep_alive);
    if (!head) return -1;
    web_send_all(r->fd, head, heap_hlen);
    free(head);
    if (data && len > 0) web_send_all(r->fd, data, len);
    web_finish(r, status);
    return 0;
}

int32_t arca_web_reply_headers(int64_t req_h, int32_t status, const char* content_type,
                               const char* extra_headers, const char* body) {
    size_t blen = body ? strlen(body) : 0;
    return arca_web_reply_bytes(req_h, status, content_type, extra_headers, (const uint8_t*)body, blen);
}

int32_t arca_web_reply(int64_t req_h, int32_t status, const char* content_type, const char* body) {
    return arca_web_reply_headers(req_h, status, content_type, "", body);
}

int32_t arca_web_reply_file(int64_t req_h, int32_t status, const char* content_type,
                            const char* extra_headers, const char* file_path) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !file_path || strstr(file_path, "..") != NULL) return -1;
    struct stat st;
    if (lstat(file_path, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) return -1;
    FILE* f = fopen(file_path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t rd = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);

    int32_t rc = arca_web_reply_bytes(req_h, status, content_type, extra_headers, buf, rd);
    free(buf);
    return rc;
}

int64_t arca_web_write_req_body_file(int64_t req_h, const char* file_path) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !file_path) return -1;
    FILE* f = fopen(file_path, "wb");
    if (!f) return -1;
    int64_t written = 0;
    if (r->body && r->body_len > 0) written = (int64_t)fwrite(r->body, 1, r->body_len, f);
    if (fclose(f) != 0) return -1;
    return written;
}

int64_t arca_web_concat_files(const char* part_paths_nl, const char* out_path) {
    if (!part_paths_nl || !out_path) return -1;
    FILE* out = fopen(out_path, "wb");
    if (!out) return -1;
    int64_t total = 0;
    char* copy = strdup(part_paths_nl);
    if (!copy) { fclose(out); return -1; }
    char* line = strtok(copy, "\n");
    while (line) {
        if (line[0]) {
            FILE* in = fopen(line, "rb");
            if (!in) { free(copy); fclose(out); return -1; }
            uint8_t buf[8192];
            size_t rd;
            while ((rd = fread(buf, 1, sizeof(buf), in)) > 0) {
                if (fwrite(buf, 1, rd, out) != rd) { fclose(in); free(copy); fclose(out); return -1; }
                total += (int64_t)rd;
            }
            fclose(in);
        }
        line = strtok(NULL, "\n");
    }
    free(copy);
    if (fclose(out) != 0) return -1;
    return total;
}

/* Each helper hands out a buffer of its own for a while, so that values read
 * one after another (two JSON fields, two query parameters) do not share
 * storage. A buffer is reused ARCA_WEB_SLOTS calls later. */
#define ARCA_WEB_SLOTS 8

const char* arca_web_json_get(const char* json, const char* key) {
    static __thread char slots[ARCA_WEB_SLOTS][4096];
    static __thread size_t next = 0;
    char* out = slots[next];
    next = (next + 1) % ARCA_WEB_SLOTS;
    out[0] = '\0';
    if (!json || !key) return out;
    char pat[256];
    if (snprintf(pat, sizeof(pat), "\"%s\"", key) >= (int)sizeof(pat)) return out;
    const char* p = strstr(json, pat);
    while (p) {
        const char* a = p + strlen(pat);
        while (*a && (*a == ' ' || *a == '\t' || *a == '\r' || *a == '\n')) a++;
        if (*a == ':') {
            a++;
            while (*a && (*a == ' ' || *a == '\t' || *a == '\r' || *a == '\n')) a++;
            size_t i = 0;
            if (*a == '"') {
                a++;
                while (*a && *a != '"' && i + 1 < sizeof(slots[0])) {
                    if (*a == '\\' && a[1]) {
                        a++;
                        if (*a == 'n') out[i++] = '\n';
                        else if (*a == 'r') out[i++] = '\r';
                        else if (*a == 't') out[i++] = '\t';
                        else if (a[0] == 'u' && isxdigit((unsigned char)a[1]) && isxdigit((unsigned char)a[2])
                                 && isxdigit((unsigned char)a[3]) && isxdigit((unsigned char)a[4])) {
                            /* Basic Latin and Latin-1 Supplement: one UTF-8 sequence. */
                            char hex[5] = { a[1], a[2], a[3], a[4], '\0' };
                            unsigned cp = (unsigned)strtoul(hex, NULL, 16);
                            a += 4;
                            if (cp < 0x80) {
                                out[i++] = (char)cp;
                            } else if (cp < 0x800 && i + 2 < sizeof(slots[0])) {
                                out[i++] = (char)(0xC0 | (cp >> 6));
                                out[i++] = (char)(0x80 | (cp & 0x3F));
                            } else if (i + 3 < sizeof(slots[0])) {
                                out[i++] = (char)(0xE0 | (cp >> 12));
                                out[i++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                                out[i++] = (char)(0x80 | (cp & 0x3F));
                            }
                        } else out[i++] = *a;
                    } else out[i++] = *a;
                    a++;
                }
            } else {
                while (*a && *a != ',' && *a != '}' && *a != ']' && *a != ' ' && *a != '\n'
                       && *a != '\r' && i + 1 < sizeof(slots[0])) {
                    out[i++] = *a++;
                }
            }
            out[i] = '\0';
            return out;
        }
        p = strstr(p + 1, pat);
    }
    return out;
}

const char* arca_web_json_escape(const char* s) {
    static __thread char slots[ARCA_WEB_SLOTS][8192];
    static __thread size_t next = 0;
    char* out = slots[next];
    next = (next + 1) % ARCA_WEB_SLOTS;
    if (!s) { out[0] = '\0'; return out; }
    size_t j = 0;
    for (const char* p = s; *p && j + 6 < sizeof(slots[0]); p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"') { out[j++] = '\\'; out[j++] = '"'; }
        else if (c == '\\') { out[j++] = '\\'; out[j++] = '\\'; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r') { out[j++] = '\\'; out[j++] = 'r'; }
        else if (c == '\t') { out[j++] = '\\'; out[j++] = 't'; }
        else if (c < 0x20) { j += (size_t)snprintf(out + j, 7, "\\u%04x", c); }
        else out[j++] = (char)c;
    }
    out[j] = '\0';
    return out;
}

const char* arca_web_url_decode(const char* s) {
    static __thread char slots[ARCA_WEB_SLOTS][2048];
    static __thread size_t next = 0;
    char* out = slots[next];
    next = (next + 1) % ARCA_WEB_SLOTS;
    if (!s) { out[0] = '\0'; return out; }
    size_t i = 0;
    while (*s && i + 1 < sizeof(slots[0])) {
        if (*s == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])) {
            char hex[3] = { s[1], s[2], '\0' };
            out[i++] = (char)strtol(hex, NULL, 16);
            s += 3;
        } else if (*s == '+') {
            out[i++] = ' ';
            s++;
        } else {
            out[i++] = *s++;
        }
    }
    out[i] = '\0';
    return out;
}
