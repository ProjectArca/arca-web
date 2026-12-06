#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#elif defined(__linux__)
#include <sys/epoll.h>
#endif

typedef struct {
    char method[16];
    char path[512];
    char query[512];
    char url[1024];
    char content_type[128];
    const char* body;
    size_t body_len;
    size_t content_length;
} ArcaParsedRequest;

extern int32_t arca_web_parse_http(const char* raw, size_t raw_len, ArcaParsedRequest* out);

typedef const char* (*ArcaWebRouteCallback)(const char* method, const char* path, const char* body, int32_t* out_status);

#define ARCA_WEB_MAX_ROUTES 128
typedef struct {
    char method[16];
    char pattern[256];
    ArcaWebRouteCallback cb;
} ArcaWebRouteEntry;

static ArcaWebRouteEntry g_web_routes[ARCA_WEB_MAX_ROUTES];
static int g_web_route_count = 0;

int32_t arca_web_register_route(const char* method, const char* pattern, ArcaWebRouteCallback cb) {
    if (g_web_route_count >= ARCA_WEB_MAX_ROUTES || !method || !pattern || !cb) return -1;
    snprintf(g_web_routes[g_web_route_count].method, 16, "%s", method);
    snprintf(g_web_routes[g_web_route_count].pattern, 256, "%s", pattern);
    g_web_routes[g_web_route_count].cb = cb;
    g_web_route_count++;
    return 0;
}

static int match_pattern(const char* pattern, const char* path) {
    const char* pat = pattern;
    const char* p = path;
    while (*pat && *p) {
        if (*pat == '*') return 1;
        if (*pat == ':') {
            pat++;
            while (*pat && *pat != '/') pat++;
            while (*p && *p != '/') p++;
        } else if (*pat == *p) {
            pat++;
            p++;
        } else {
            return 0;
        }
    }
    return *pat == *p;
}

static void handle_http_conn(int client_fd) {
    int cflags = fcntl(client_fd, F_GETFL, 0);
    if (cflags >= 0) fcntl(client_fd, F_SETFL, cflags & ~O_NONBLOCK);

    char* buf = (char*)malloc(65536);
    if (!buf) { close(client_fd); return; }
    ssize_t total = 0;
    while (total < 65535) {
        ssize_t n = read(client_fd, buf + total, (size_t)(65535 - total));
        if (n <= 0) break;
        total += n;
        buf[total] = '\0';
        const char* hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) {
            const char* cl = strcasestr(buf, "Content-Length:");
            size_t content_len = (cl && cl < hdr_end) ? (size_t)strtoull(cl + 15, NULL, 10) : 0;
            size_t body_have = (size_t)(total - ((hdr_end + 4) - buf));
            if (body_have >= content_len) break;
        }
    }
    if (total > 0) {
        buf[total] = '\0';
        ArcaParsedRequest req;
        if (arca_web_parse_http(buf, (size_t)total, &req) == 0) {
            int32_t status = 404;
            const char* resp_body = "{\"error\":\"Not Found\"}";
            for (int i = 0; i < g_web_route_count; i++) {
                if (strcmp(g_web_routes[i].method, req.method) == 0 &&
                    match_pattern(g_web_routes[i].pattern, req.path)) {
                    status = 200;
                    resp_body = g_web_routes[i].cb(req.method, req.path, req.body ? req.body : "", &status);
                    break;
                }
            }
            const char* reason = (status == 200) ? "OK" : (status == 201) ? "Created" : "Not Found";
            size_t blen = resp_body ? strlen(resp_body) : 0;
            char hdr[512];
            int hlen = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                status, reason, blen);
            if (hlen > 0) write(client_fd, hdr, (size_t)hlen);
            if (blen > 0) write(client_fd, resp_body, blen);
        }
    }
    free(buf);
    close(client_fd);
}

int32_t arca_web_listen(const char* host, int32_t port) {
    signal(SIGPIPE, SIG_IGN);
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -1;
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = (host && strcmp(host, "127.0.0.1") == 0) ? inet_addr("127.0.0.1") : INADDR_ANY;

    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(srv); return -1; }
    if (listen(srv, 1024) < 0) { close(srv); return -1; }
    int flags = fcntl(srv, F_GETFL, 0);
    fcntl(srv, F_SETFL, flags | O_NONBLOCK);

    printf("arca-web listening on %s:%d\n", host ? host : "0.0.0.0", port);
    fflush(stdout);

#if defined(__APPLE__) || defined(__FreeBSD__)
    int kq = kqueue();
    struct kevent ev;
    EV_SET(&ev, srv, EVFILT_READ, EV_ADD, 0, 0, NULL);
    kevent(kq, &ev, 1, NULL, 0, NULL);
    struct kevent events[64];
    while (1) {
        int nev = kevent(kq, NULL, 0, events, 64, NULL);
        for (int i = 0; i < nev; i++) {
            if ((int)events[i].ident == srv) {
                while (1) {
                    int cfd = accept(srv, NULL, NULL);
                    if (cfd < 0) break;
                    handle_http_conn(cfd);
                }
            }
        }
    }
    close(kq);
#elif defined(__linux__)
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = srv };
    epoll_ctl(ep, EPOLL_CTL_ADD, srv, &ev);
    struct epoll_event events[64];
    while (1) {
        int nev = epoll_wait(ep, events, 64, -1);
        for (int i = 0; i < nev; i++) {
            if (events[i].data.fd == srv) {
                while (1) {
                    int cfd = accept(srv, NULL, NULL);
                    if (cfd < 0) break;
                    handle_http_conn(cfd);
                }
            }
        }
    }
    close(ep);
#else
    while (1) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd >= 0) handle_http_conn(cfd);
    }
#endif
    close(srv);
    return 0;
}

const char* arca_web_mime_type(const char* path) {
    if (!path) return "application/octet-stream";
    const char* dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".js") == 0) return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".css") == 0) return "text/css; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json";
    if (strcmp(dot, ".wasm") == 0) return "application/wasm";
    return "application/octet-stream";
}

// === High-Performance kqueue Request-Loop API for Pure-Arca Apps ===
#include <stdbool.h>
#include <ctype.h>
#include <netinet/tcp.h>
#include <sys/stat.h>
extern const char* arca_web_query_get(const char* url, const char* key);

typedef struct {
    int sfd;
    int kq;
    struct kevent events[256];
    int nev;
    int idx;
} ArcaWebServer;

typedef struct {
    int fd;
    char method[16];
    char path[2048];
    char query[2048];
    char headers[4096];
    uint8_t* raw;
    const uint8_t* body;
    size_t body_len;
    bool keep_alive;
} ArcaWebRequest;

static ArcaWebRequest g_cur_req;

int64_t arca_web_bind(int32_t port) {
    signal(SIGPIPE, SIG_IGN);
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return 0;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    fcntl(sfd, F_SETFL, fcntl(sfd, F_GETFL, 0) | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(sfd); return 0; }
    if (listen(sfd, 1024) < 0) { close(sfd); return 0; }

    ArcaWebServer* srv = (ArcaWebServer*)calloc(1, sizeof(ArcaWebServer));
    srv->sfd = sfd;
    srv->kq = kqueue();
    struct kevent ev;
    EV_SET(&ev, sfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    kevent(srv->kq, &ev, 1, NULL, 0, NULL);
    return (int64_t)(intptr_t)srv;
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

int64_t arca_web_next_request(int64_t srv_h) {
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

        if (ev.flags & EV_EOF) {
            close(fd);
            continue;
        }

        size_t cap = 8192, total = 0;
        uint8_t* raw = (uint8_t*)malloc(cap);
        char* hdr_end = NULL;
        while (1) {
            if (total + 4096 >= cap) {
                cap *= 2;
                raw = (uint8_t*)realloc(raw, cap);
            }
            ssize_t n = recv(fd, raw + total, 4096, 0);
            if (n > 0) {
                total += (size_t)n;
                raw[total] = '\0';
                hdr_end = strstr((char*)raw, "\r\n\r\n");
                if (hdr_end) break;
                if (total > 65536) break;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (total == 0) break;
                usleep(100);
            } else {
                break;
            }
        }

        if (!hdr_end) {
            free(raw);
            if (total == 0 && (errno != EAGAIN && errno != EWOULDBLOCK)) close(fd);
            continue;
        }

        size_t hdr_len = (size_t)(hdr_end - (char*)raw) + 4;
        *hdr_end = '\0';

        char cl_str[32] = {0};
        web_extract_hdr((char*)raw, "Content-Length", cl_str, sizeof(cl_str));
        size_t content_len = cl_str[0] ? (size_t)strtoull(cl_str, NULL, 10) : 0;

        while (total - hdr_len < content_len) {
            size_t need = content_len - (total - hdr_len);
            if (total + need + 1 >= cap) {
                cap = total + need + 4096;
                raw = (uint8_t*)realloc(raw, cap);
            }
            ssize_t n = recv(fd, raw + total, need, 0);
            if (n > 0) total += (size_t)n;
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) usleep(100);
            else break;
        }
        raw[total] = '\0';

        if (g_cur_req.raw) { free(g_cur_req.raw); g_cur_req.raw = NULL; }
        memset(&g_cur_req, 0, sizeof(g_cur_req));
        g_cur_req.fd = fd;
        g_cur_req.raw = raw;

        char* line_end = strstr((char*)raw, "\r\n");
        char url[4096] = "/";
        sscanf((char*)raw, "%15s %4095s", g_cur_req.method, url);
        char* qm = strchr(url, '?');
        if (qm) {
            *qm = '\0';
            snprintf(g_cur_req.query, sizeof(g_cur_req.query), "%s", qm + 1);
        }
        snprintf(g_cur_req.path, sizeof(g_cur_req.path), "%s", url);
        if (line_end) {
            snprintf(g_cur_req.headers, sizeof(g_cur_req.headers), "%s", line_end + 2);
        }
        g_cur_req.body = raw + hdr_len;
        g_cur_req.body_len = (total >= hdr_len + content_len) ? content_len : (total - hdr_len);
        g_cur_req.keep_alive = (strcasestr(g_cur_req.headers, "Connection: close") == NULL);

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
    static char buf[1024];
    buf[0] = '\0';
    if (r && name) web_extract_hdr(r->headers, name, buf, sizeof(buf));
    return buf;
}
const char* arca_web_req_body(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return (r && r->body) ? (const char*)r->body : "";
}
int64_t arca_web_req_body_len(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? (int64_t)r->body_len : 0;
}
int32_t arca_web_req_fd(int64_t req_h) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    return r ? (int32_t)r->fd : -1;
}

static void web_send_all(int fd, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) usleep(50);
        else break;
    }
}

static const char* web_status_text(int s) {
    switch (s) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return "Internal Server Error";
    }
}

int32_t arca_web_reply_headers(int64_t req_h, int32_t status, const char* content_type, const char* extra_headers, const char* body) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r) return -1;
    size_t blen = body ? strlen(body) : 0;
    char hdr[2048];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Authorization, Content-Type, Accept\r\n"
        "%s"
        "Connection: %s\r\n\r\n",
        status, web_status_text(status),
        content_type ? content_type : "application/json",
        blen,
        extra_headers ? extra_headers : "",
        r->keep_alive ? "keep-alive" : "close");
    web_send_all(r->fd, (const uint8_t*)hdr, (size_t)hlen);
    if (blen > 0) web_send_all(r->fd, (const uint8_t*)body, blen);
    if (!r->keep_alive) close(r->fd);
    return 0;
}

int32_t arca_web_reply(int64_t req_h, int32_t status, const char* content_type, const char* body) {
    return arca_web_reply_headers(req_h, status, content_type, "", body);
}

int32_t arca_web_reply_file(int64_t req_h, int32_t status, const char* content_type, const char* extra_headers, const char* file_path) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !file_path) return -1;
    FILE* f = fopen(file_path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return -1; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1);
    size_t rd = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);

    char hdr[2048];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "%s"
        "Connection: %s\r\n\r\n",
        status, web_status_text(status),
        content_type ? content_type : "application/octet-stream",
        rd, extra_headers ? extra_headers : "", r->keep_alive ? "keep-alive" : "close");
    web_send_all(r->fd, (const uint8_t*)hdr, (size_t)hlen);
    if (rd > 0) web_send_all(r->fd, buf, rd);
    free(buf);
    if (!r->keep_alive) close(r->fd);
    return 0;
}

int64_t arca_web_write_req_body_file(int64_t req_h, const char* file_path) {
    ArcaWebRequest* r = (ArcaWebRequest*)(intptr_t)req_h;
    if (!r || !file_path) return -1;
    FILE* f = fopen(file_path, "wb");
    if (!f) return -1;
    if (r->body && r->body_len > 0) fwrite(r->body, 1, r->body_len, f);
    fclose(f);
    return (int64_t)r->body_len;
}

int64_t arca_web_concat_files(const char* part_paths_nl, const char* out_path) {
    if (!part_paths_nl || !out_path) return -1;
    FILE* out = fopen(out_path, "wb");
    if (!out) return -1;
    int64_t total = 0;
    char* copy = strdup(part_paths_nl);
    char* line = strtok(copy, "\n");
    while (line) {
        if (line[0]) {
            FILE* in = fopen(line, "rb");
            if (in) {
                uint8_t buf[8192];
                size_t rd;
                while ((rd = fread(buf, 1, sizeof(buf), in)) > 0) {
                    fwrite(buf, 1, rd, out);
                    total += (int64_t)rd;
                }
                fclose(in);
            }
        }
        line = strtok(NULL, "\n");
    }
    free(copy);
    fclose(out);
    return total;
}

const char* arca_web_json_get(const char* json, const char* key) {
    static char out[4096];
    out[0] = '\0';
    if (!json || !key) return out;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char* p = strstr(json, pat);
    while (p) {
        const char* a = p + strlen(pat);
        while (*a && (*a == ' ' || *a == '\t' || *a == '\r' || *a == '\n')) a++;
        if (*a == ':') {
            a++;
            while (*a && (*a == ' ' || *a == '\t' || *a == '\r' || *a == '\n')) a++;
            if (*a == '"') {
                a++;
                size_t i = 0;
                while (*a && *a != '"' && i + 1 < sizeof(out)) {
                    if (*a == '\\' && a[1]) {
                        a++;
                        if (*a == 'n') out[i++] = '\n';
                        else if (*a == 'r') out[i++] = '\r';
                        else if (*a == 't') out[i++] = '\t';
                        else out[i++] = *a;
                    } else out[i++] = *a;
                    a++;
                }
                out[i] = '\0';
                return out;
            }
            size_t i = 0;
            while (*a && *a != ',' && *a != '}' && *a != ']' && *a != ' ' && *a != '\n' && i + 1 < sizeof(out)) {
                out[i++] = *a++;
            }
            out[i] = '\0';
            return out;
        }
        p = strstr(p + 1, pat);
    }
    return out;
}

const char* arca_web_json_escape(const char* s) {
    static char out[8192];
    if (!s) return "";
    size_t j = 0;
    for (const char* p = s; *p && j + 6 < sizeof(out); p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"') { out[j++] = '\\'; out[j++] = '"'; }
        else if (c == '\\') { out[j++] = '\\'; out[j++] = '\\'; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r') { out[j++] = '\\'; out[j++] = 'r'; }
        else if (c == '\t') { out[j++] = '\\'; out[j++] = 't'; }
        else out[j++] = (char)c;
    }
    out[j] = '\0';
    return out;
}

const char* arca_web_url_decode(const char* s) {
    static char out[2048];
    if (!s) return "";
    size_t i = 0;
    while (*s && i + 1 < sizeof(out)) {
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
