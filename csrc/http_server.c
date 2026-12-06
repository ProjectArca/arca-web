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
