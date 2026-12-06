/* Request loop of arca-web: one thread takes one request at a time. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <strings.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include "http_server.h"

int64_t arca_web_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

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

typedef struct {
    int sfd;
    int kq;
    int32_t port;
    struct kevent events[256];
    int nev;
    int idx;
} ArcaWebServer;

/* The request being served per thread. Its buffer lives until the next request is read. */
static _Thread_local ArcaWebRequest g_cur_req;
static _Thread_local uint8_t g_tls_read_buf[8192];

int64_t arca_web_bind(int32_t port) {
    signal(SIGPIPE, SIG_IGN);
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return 0;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(sfd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    fcntl(sfd, F_SETFL, fcntl(sfd, F_GETFL, 0) | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);
    if (port <= 0 || bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(sfd); return 0; }
    if (listen(sfd, 1024) < 0) { close(sfd); return 0; }

    ArcaWebServer* srv = (ArcaWebServer*)calloc(1, sizeof(ArcaWebServer));
    if (!srv) { close(sfd); return 0; }
    srv->sfd = sfd;
    srv->port = port;
    srv->kq = kqueue();
    if (srv->kq < 0) { free(srv); close(sfd); return 0; }
    struct kevent ev;
    EV_SET(&ev, sfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    kevent(srv->kq, &ev, 1, NULL, 0, NULL);
    return (int64_t)(intptr_t)srv;
}

int32_t arca_web_server_sfd(int64_t srv_h) {
    ArcaWebServer* srv = (ArcaWebServer*)(intptr_t)srv_h;
    return srv ? srv->sfd : -1;
}
int32_t arca_web_server_kq(int64_t srv_h) {
    ArcaWebServer* srv = (ArcaWebServer*)(intptr_t)srv_h;
    return srv ? srv->kq : -1;
}
int32_t arca_web_server_port(int64_t srv_h) {
    ArcaWebServer* srv = (ArcaWebServer*)(intptr_t)srv_h;
    return srv ? srv->port : 0;
}

static void web_extract_hdr(const char* hdrs, const char* name, char* out, size_t out_sz) {
    out[0] = '\0';
    size_t nlen = strlen(name);
    const char* p = hdrs;
    while (*p) {
        const char* eol = strstr(p, "\r\n");
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > nlen + 1 && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char* val = p + nlen + 1;
            while (*val == ' ' || *val == '\t') val++;
            size_t vlen = (size_t)((p + llen) - val);
            if (vlen >= out_sz) vlen = out_sz - 1;
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return;
        }
        if (!eol) break;
        p = eol + 2;
    }
}

/* Number of header lines named `name`, whatever their case. */
static int web_count_hdr(const char* hdrs, const char* name) {
    size_t nlen = strlen(name);
    int count = 0;
    const char* p = hdrs;
    while (*p) {
        const char* eol = strstr(p, "\r\n");
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > nlen + 1 && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') count++;
        if (!eol) break;
        p = eol + 2;
    }
    return count;
}

static void web_send_short(int fd, const char* status_line) {
    char reply[160];
    int len = snprintf(reply, sizeof(reply),
                       "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status_line);
    if (len > 0 && (size_t)len < sizeof(reply)) {
        ssize_t ignored = send(fd, reply, (size_t)len, 0);
        (void)ignored;
    }
}

/*
 * Reads one request from `fd`.
 * Returns 1 when a request is ready, 0 when nothing is readable yet (the
 * connection stays open), -1 when the request could not be read: the client
 * went away or stalled, or the request was refused with an error reply. In
 * every -1 case the connection has been closed.
 */
int32_t arca_web_read_request_tls(int fd, ArcaWebRequest* out_req) {
    size_t cap = sizeof(g_tls_read_buf), total = 0;
    uint8_t* raw = g_tls_read_buf;
    bool on_heap = false;
    char* hdr_end = NULL;
    int64_t deadline = 0;

    while (!hdr_end) {
        if (total + 1 >= cap) {
            if (cap >= ARCA_WEB_MAX_HEAD) { web_send_short(fd, "431 Request Header Fields Too Large"); goto failed; }
            size_t next_cap = cap * 2;
            if (next_cap > ARCA_WEB_MAX_HEAD) next_cap = ARCA_WEB_MAX_HEAD;
            uint8_t* grown = on_heap ? (uint8_t*)realloc(raw, next_cap) : (uint8_t*)malloc(next_cap);
            if (!grown) goto failed;
            if (!on_heap && total > 0) memcpy(grown, raw, total);
            raw = grown;
            cap = next_cap;
            on_heap = true;
        }
        ssize_t n = recv(fd, raw + total, cap - 1 - total, 0);
        if (n > 0) {
            if (memchr(raw + total, '\0', (size_t)n) != NULL) {
                web_send_short(fd, "400 Bad Request");
                goto failed;
            }
            total += (size_t)n;
            raw[total] = '\0';
            hdr_end = strstr((char*)raw, "\r\n\r\n");
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (total == 0) { if (on_heap) free(raw); return 0; }
            if (!deadline) deadline = arca_web_now_ms() + ARCA_WEB_RECV_TIMEOUT_MS;
            if (arca_web_now_ms() > deadline) goto failed;
            usleep(50);
        } else {
            goto failed;
        }
    }

    size_t hdr_len = (size_t)(hdr_end - (char*)raw) + 4;
    if (hdr_len > ARCA_WEB_MAX_HEAD) {
        web_send_short(fd, "431 Request Header Fields Too Large");
        goto failed;
    }
    *hdr_end = '\0';
    for (const char* s = (const char*)raw; *s; s++) {
        if (*s == '\n' && (s == (const char*)raw || s[-1] != '\r')) {
            web_send_short(fd, "400 Bad Request");
            goto failed;
        }
    }
    char cl_str[32] = {0}, te[32] = {0};
    web_extract_hdr((char*)raw, "Content-Length", cl_str, sizeof(cl_str));
    web_extract_hdr((char*)raw, "Transfer-Encoding", te, sizeof(te));
    if (te[0] || web_count_hdr((char*)raw, "Content-Length") > 1 || web_count_hdr((char*)raw, "Host") > 1) {
        web_send_short(fd, "400 Bad Request");
        goto failed;
    }
    size_t content_len = 0;
    if (cl_str[0]) {
        char* end = NULL;
        unsigned long long value = strtoull(cl_str, &end, 10);
        if (end == cl_str || *end != '\0' || cl_str[0] == '-') {
            web_send_short(fd, "400 Bad Request");
            goto failed;
        }
        if (value > ARCA_WEB_MAX_BODY) {
            web_send_short(fd, "413 Payload Too Large");
            goto failed;
        }
        content_len = (size_t)value;
    }
    if (hdr_len + content_len + 1 > cap) {
        size_t next_cap = hdr_len + content_len + 1;
        uint8_t* grown = on_heap ? (uint8_t*)realloc(raw, next_cap) : (uint8_t*)malloc(next_cap);
        if (!grown) goto failed;
        if (!on_heap && total > 0) memcpy(grown, raw, total);
        raw = grown;
        cap = next_cap;
        on_heap = true;
    }
    while (total - hdr_len < content_len) {
        ssize_t n = recv(fd, raw + total, content_len - (total - hdr_len), 0);
        if (n > 0) {
            total += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!deadline) deadline = arca_web_now_ms() + ARCA_WEB_RECV_TIMEOUT_MS;
            if (arca_web_now_ms() > deadline) goto failed;
            usleep(50);
        } else {
            goto failed;
        }
    }
    raw[total] = '\0';

    const char* line_end = strstr((char*)raw, "\r\n");
    size_t line_len = line_end ? (size_t)(line_end - (char*)raw) : hdr_len;
    const char* sp1 = (const char*)memchr(raw, ' ', line_len);
    if (!sp1 || sp1 == (const char*)raw) { web_send_short(fd, "400 Bad Request"); goto failed; }
    size_t mlen = (size_t)(sp1 - (const char*)raw);
    if (mlen >= sizeof(out_req->method)) mlen = sizeof(out_req->method) - 1;
    const char* uri = sp1 + 1;
    size_t rem_len = (size_t)(((const char*)raw + line_len) - uri);
    const char* sp2 = (const char*)memchr(uri, ' ', rem_len);
    size_t ulen = sp2 ? (size_t)(sp2 - uri) : rem_len;
    if (ulen == 0 || uri[0] != '/') { web_send_short(fd, "400 Bad Request"); goto failed; }

    if (out_req->raw_heap && out_req->raw) free(out_req->raw);
    out_req->fd = fd;
    out_req->raw = raw;
    out_req->raw_heap = on_heap;
    out_req->handled = 0;
    out_req->last_status = 0;
    out_req->extra_headers[0] = '\0';
    out_req->peer_ip[0] = '\0';
    memcpy(out_req->method, raw, mlen);
    out_req->method[mlen] = '\0';

    const char* qm = (const char*)memchr(uri, '?', ulen);
    if (qm) {
        size_t plen = (size_t)(qm - uri);
        if (plen >= sizeof(out_req->path)) plen = sizeof(out_req->path) - 1;
        memcpy(out_req->path, uri, plen);
        out_req->path[plen] = '\0';
        size_t qlen = ulen - (size_t)(qm - uri) - 1;
        if (qlen >= sizeof(out_req->query)) qlen = sizeof(out_req->query) - 1;
        memcpy(out_req->query, qm + 1, qlen);
        out_req->query[qlen] = '\0';
    } else {
        size_t plen = ulen < sizeof(out_req->path) ? ulen : sizeof(out_req->path) - 1;
        memcpy(out_req->path, uri, plen);
        out_req->path[plen] = '\0';
        out_req->query[0] = '\0';
    }

    if (line_end) {
        size_t hbytes = (size_t)(hdr_end - (line_end + 2));
        if (hbytes >= sizeof(out_req->headers)) hbytes = sizeof(out_req->headers) - 1;
        memcpy(out_req->headers, line_end + 2, hbytes);
        out_req->headers[hbytes] = '\0';
    } else {
        out_req->headers[0] = '\0';
    }
    out_req->body = (const char*)raw + hdr_len;
    out_req->body_len = content_len;
    bool http10 = sp2 && (size_t)(line_end ? line_end - sp2 : 0) >= 9 && memcmp(sp2 + 1, "HTTP/1.0", 8) == 0;
    bool asks_close = strcasestr(out_req->headers, "Connection: close") != NULL;
    bool asks_keep = strcasestr(out_req->headers, "Connection: keep-alive") != NULL;
    out_req->keep_alive = !asks_close && (!http10 || asks_keep);
    return 1;

failed:
    if (on_heap) free(raw);
    close(fd);
    return -1;
}

int64_t arca_web_next_request(int64_t srv_h) {
    arca_request_arena_reset();
    ArcaWebServer* srv = (ArcaWebServer*)(intptr_t)srv_h;
    if (!srv) return 0;

    while (1) {
        if (srv->idx >= srv->nev) {
            srv->nev = kevent(srv->kq, NULL, 0, srv->events, 256, NULL);
            srv->idx = 0;
            if (srv->nev <= 0) continue;
        }
        struct kevent ev = srv->events[srv->idx++];
        int fd = (int)ev.ident;

        if (fd == srv->sfd) {
            while (1) {
                int cfd = accept(srv->sfd, NULL, NULL);
                if (cfd < 0) break;
                int nd = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
                fcntl(cfd, F_SETFL, fcntl(cfd, F_GETFL, 0) | O_NONBLOCK);
                struct kevent cev;
                EV_SET(&cev, cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
                kevent(srv->kq, &cev, 1, NULL, 0, NULL);
            }
            continue;
        }

        int got = arca_web_read_request_tls(fd, &g_cur_req);
        if (got != 1) {
            if (got == 0 && (ev.flags & EV_EOF)) close(fd);
            continue;
        }
        if (ev.flags & EV_EOF) g_cur_req.keep_alive = false;
        return (int64_t)(intptr_t)&g_cur_req;
    }
}

const char* arca_web_req_method(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? r->method : "";
}
const char* arca_web_req_path(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? r->path : "";
}
const char* arca_web_req_query(int64_t req_h, const char* key) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !key || !r->query[0]) return "";
    char full[2052];
    snprintf(full, sizeof(full), "?%s", r->query);
    return arca_web_query_get(full, key);
}
const char* arca_web_req_header(int64_t req_h, const char* name) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    static _Thread_local char slots[8][1024];
    static _Thread_local int idx = 0;
    char* buf = slots[idx];
    idx = (idx + 1) & 7;
    buf[0] = '\0';
    if (r && name) web_extract_hdr(r->headers, name, buf, 1024);
    return buf;
}
const char* arca_web_req_body(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return (r && r->body) ? r->body : "";
}
int64_t arca_web_req_body_len(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? (int64_t)r->body_len : 0;
}
int32_t arca_web_req_fd(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? r->fd : -1;
}
const char* arca_web_req_peer_ip(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r) return "local";
    if (!r->peer_ip[0] && r->fd >= 0) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        if (getpeername(r->fd, (struct sockaddr*)&peer, &plen) == 0) {
            inet_ntop(AF_INET, &peer.sin_addr, r->peer_ip, sizeof(r->peer_ip));
        } else {
            snprintf(r->peer_ip, sizeof(r->peer_ip), "local");
        }
    }
    return r->peer_ip[0] ? r->peer_ip : "local";
}
