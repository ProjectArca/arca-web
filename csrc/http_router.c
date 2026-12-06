/* Callback router of arca-web: register routes, then run arca_web_listen. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "http_server.h"

#define ARCA_WEB_MAX_ROUTES 128
/* The router reads a whole request into one buffer of this size. */
#define ARCA_WEB_ROUTER_MAX_REQUEST 65536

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

static void web_send_all(int fd, const char* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
}

static void web_refuse(int fd, const char* status_line) {
    char reply[160];
    int len = snprintf(reply, sizeof(reply),
                       "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status_line);
    if (len > 0 && (size_t)len < sizeof(reply)) web_send_all(fd, reply, (size_t)len);
}

/* Parses the request head that was read into `buf` (NUL-terminated at the end
 * of the head). Returns the declared body length, or -1 for a request that
 * cannot be served. */
static long long web_declared_body(const char* head) {
    const char* te = strcasestr(head, "Transfer-Encoding:");
    if (te) return -1; /* chunked bodies are not read by this server */
    const char* cl = strcasestr(head, "Content-Length:");
    if (!cl) return 0;
    if (strcasestr(cl + 1, "Content-Length:")) return -1; /* two lengths: ambiguous */
    char* end = NULL;
    long long len = strtoll(cl + 15, &end, 10);
    if (end == cl + 15 || len < 0) return -1;
    return len;
}

static void handle_http_conn(int client_fd) {
    int cflags = fcntl(client_fd, F_GETFL, 0);
    if (cflags >= 0) fcntl(client_fd, F_SETFL, cflags & ~O_NONBLOCK);
    struct timeval tv = { ARCA_WEB_RECV_TIMEOUT_MS / 1000, 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    size_t cap = ARCA_WEB_ROUTER_MAX_REQUEST;
    char* buf = (char*)malloc(cap);
    if (!buf) { close(client_fd); return; }
    ssize_t total = 0;
    char* hdr_end = NULL;
    long long content_len = 0;
    while (total < (ssize_t)cap - 1) {
        ssize_t n = read(client_fd, buf + total, cap - 1 - (size_t)total);
        if (n <= 0) break;
        total += n;
        buf[total] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) {
            *hdr_end = '\0';
            content_len = web_declared_body(buf);
            if (content_len < 0) { web_refuse(client_fd, "400 Bad Request"); goto done; }
            if ((size_t)content_len > ARCA_WEB_MAX_BODY) { web_refuse(client_fd, "413 Payload Too Large"); goto done; }
            size_t head_len = (size_t)(hdr_end - buf) + 4;
            /* A body that does not fit this buffer is larger than the router serves. */
            if (head_len + (size_t)content_len + 1 > cap) { web_refuse(client_fd, "413 Payload Too Large"); goto done; }
            if ((size_t)(total - (ssize_t)head_len) >= (size_t)content_len) break;
        }
        if (!hdr_end && (size_t)total > ARCA_WEB_MAX_HEAD) { web_refuse(client_fd, "431 Request Header Fields Too Large"); goto done; }
    }
    if (!hdr_end) goto done;

    ArcaParsedRequest req;
    if (arca_web_parse_http(buf, (size_t)total, &req) != 0) goto done;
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
    char* head = (char*)malloc(256 + blen);
    if (!head) goto done;
    int hlen = snprintf(head, 256 + blen,
                        "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\n"
                        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                        status, reason, blen);
    if (hlen > 0 && (size_t)hlen < 256 + blen) web_send_all(client_fd, head, (size_t)hlen);
    free(head);
    if (blen > 0) web_send_all(client_fd, resp_body, blen);

done:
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

    if (port <= 0 || bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(srv); return -1; }
    if (listen(srv, 1024) < 0) { close(srv); return -1; }
    int flags = fcntl(srv, F_GETFL, 0);
    fcntl(srv, F_SETFL, flags & ~O_NONBLOCK);

    printf("arca-web listening on %s:%d\n", host ? host : "0.0.0.0", port);
    fflush(stdout);

    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_http_conn(cfd);
    }
    close(srv);
    return 0;
}
