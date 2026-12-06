#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <arpa/inet.h>
#include "http_server.h"

static int str_has_crlf(const char* s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (*s == '\r' || *s == '\n') return 1;
    }
    return 0;
}

static int headers_block_safe(const char* h) {
    if (!h || !*h) return 1;
    if (strstr(h, "\r\n\r\n") != NULL || strstr(h, "\n\n") != NULL) return 0;
    for (const char* p = h; *p; p++) {
        if (*p == '\n' && (p == h || p[-1] != '\r')) return 0;
        if (*p == '\r' && p[1] != '\n') return 0;
    }
    return 1;
}

static int addr_is_ssrf_blocked(const struct sockaddr* sa) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in*)sa)->sin_addr.s_addr);
        /* Always block link-local / cloud metadata 169.254.0.0/16 & 0.0.0.0/8 */
        if ((ip & 0xFFFF0000u) == 0xA9FE0000u || (ip & 0xFF000000u) == 0x00000000u) return 1;
        const char* block_priv = getenv("ARCA_HTTP_BLOCK_PRIVATE");
        if (block_priv && strcmp(block_priv, "1") == 0) {
            if ((ip & 0xFF000000u) == 0x7F000000u /* 127/8 */
                || (ip & 0xFF000000u) == 0x0A000000u /* 10/8 */
                || (ip & 0xFFF00000u) == 0xAC100000u /* 172.16/12 */
                || (ip & 0xFFFF0000u) == 0xC0A80000u) { /* 192.168/16 */
                return 1;
            }
        }
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6* s6 = (const struct sockaddr_in6*)sa;
        const uint8_t* b = s6->sin6_addr.s6_addr;
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1; /* fe80::/10 link-local */
    }
    return 0;
}

static int parse_url_parts(const char* url, char* host, size_t hcap, char* port, size_t pcap, char* path, size_t pathcap) {
    if (!url || strncmp(url, "http://", 7) != 0) return -1;
    const char* p = url + 7;
    if (str_has_crlf(p)) return -1;
    const char* slash = strchr(p, '/');
    const char* colon = strchr(p, ':');
    size_t hlen = 0;
    if (colon && (!slash || colon < slash)) {
        hlen = (size_t)(colon - p);
        const char* pend = slash ? slash : (p + strlen(p));
        size_t plen = (size_t)(pend - (colon + 1));
        if (plen >= pcap) plen = pcap - 1;
        memcpy(port, colon + 1, plen);
        port[plen] = '\0';
    } else {
        hlen = slash ? (size_t)(slash - p) : strlen(p);
        snprintf(port, pcap, "80");
    }
    if (hlen >= hcap) hlen = hcap - 1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    snprintf(path, pathcap, "%s", slash ? slash : "/");
    return 0;
}

int32_t arca_web_client_stream_forward(int32_t client_fd, const char* url, const char* method, const char* body) {
    char host[256], port[16], path[1024];
    if (str_has_crlf(method)) return -1;
    if (parse_url_parts(url, host, sizeof(host), port, sizeof(port), path, sizeof(path)) != 0) return -1;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    int ufd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        if (addr_is_ssrf_blocked(rp->ai_addr)) continue;
        ufd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (ufd >= 0 && connect(ufd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        if (ufd >= 0) close(ufd);
        ufd = -1;
    }
    freeaddrinfo(res);
    if (ufd < 0) return -1;

    size_t blen = body ? strlen(body) : 0;
    size_t req_cap = 2048 + blen;
    char* req = (char*)malloc(req_cap);
    if (!req) { close(ufd); return -1; }
    int rlen = snprintf(req, 2048,
        "%s %s HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        method ? method : "POST", path, host, port, blen);
    if (rlen > 0 && (size_t)rlen < 2048) {
        if (blen > 0) memcpy(req + rlen, body, blen);
        size_t total = (size_t)rlen + blen, sent = 0;
        while (sent < total) {
            ssize_t n = write(ufd, req + sent, total - sent);
            if (n > 0) sent += (size_t)n;
            else if (n < 0 && errno == EINTR) continue;
            else break;
        }
    }
    free(req);

    char chunk[4096];
    ssize_t n;
    while ((n = read(ufd, chunk, sizeof(chunk))) > 0) {
        if (write(client_fd, chunk, (size_t)n) < 0) break;
    }
    close(ufd);
    return 0;
}

#include <dlfcn.h>
#include <pthread.h>

#define ARCA_SSL_VERIFY_PEER 0x01
#define ARCA_SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define ARCA_TLSEXT_NAMETYPE_host_name 0

typedef void ArcaSslCtx;
typedef void ArcaSsl;

typedef struct {
    const void* (*tls_client_method)(void);
    ArcaSslCtx* (*ctx_new)(const void*);
    void (*ctx_set_verify)(ArcaSslCtx*, int, void*);
    int (*ctx_set_default_verify_paths)(ArcaSslCtx*);
    ArcaSsl* (*ssl_new)(ArcaSslCtx*);
    long (*ssl_ctrl)(ArcaSsl*, int, long, void*);
    int (*ssl_set1_host)(ArcaSsl*, const char*);
    int (*ssl_set_fd)(ArcaSsl*, int);
    int (*ssl_connect)(ArcaSsl*);
    int (*ssl_write)(ArcaSsl*, const void*, int);
    int (*ssl_read)(ArcaSsl*, void*, int);
    int (*ssl_shutdown)(ArcaSsl*);
    void (*ssl_free)(ArcaSsl*);
    void (*ctx_free)(ArcaSslCtx*);
    int ready;
} ArcaTlsApi;

static ArcaTlsApi g_tls = {0};
static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;

static void init_tls_api(void) {
    const char* candidates[] = {
        "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
        "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
        "libssl.3.dylib",
        "libssl.so.3",
        "libssl.so",
        NULL
    };
    void* handle = NULL;
    for (int i = 0; candidates[i]; i++) {
        handle = dlopen(candidates[i], RTLD_LAZY | RTLD_LOCAL);
        if (handle) break;
    }
    if (!handle) return;
    g_tls.tls_client_method = (const void* (*)(void))dlsym(handle, "TLS_client_method");
    g_tls.ctx_new = (ArcaSslCtx* (*)(const void*))dlsym(handle, "SSL_CTX_new");
    g_tls.ctx_set_verify = (void (*)(ArcaSslCtx*, int, void*))dlsym(handle, "SSL_CTX_set_verify");
    g_tls.ctx_set_default_verify_paths = (int (*)(ArcaSslCtx*))dlsym(handle, "SSL_CTX_set_default_verify_paths");
    g_tls.ssl_new = (ArcaSsl* (*)(ArcaSslCtx*))dlsym(handle, "SSL_new");
    g_tls.ssl_ctrl = (long (*)(ArcaSsl*, int, long, void*))dlsym(handle, "SSL_ctrl");
    g_tls.ssl_set1_host = (int (*)(ArcaSsl*, const char*))dlsym(handle, "SSL_set1_host");
    g_tls.ssl_set_fd = (int (*)(ArcaSsl*, int))dlsym(handle, "SSL_set_fd");
    g_tls.ssl_connect = (int (*)(ArcaSsl*))dlsym(handle, "SSL_connect");
    g_tls.ssl_write = (int (*)(ArcaSsl*, const void*, int))dlsym(handle, "SSL_write");
    g_tls.ssl_read = (int (*)(ArcaSsl*, void*, int))dlsym(handle, "SSL_read");
    g_tls.ssl_shutdown = (int (*)(ArcaSsl*))dlsym(handle, "SSL_shutdown");
    g_tls.ssl_free = (void (*)(ArcaSsl*))dlsym(handle, "SSL_free");
    g_tls.ctx_free = (void (*)(ArcaSslCtx*))dlsym(handle, "SSL_CTX_free");
    if (g_tls.tls_client_method && g_tls.ctx_new && g_tls.ctx_set_verify &&
        g_tls.ctx_set_default_verify_paths && g_tls.ssl_new && g_tls.ssl_ctrl &&
        g_tls.ssl_set1_host && g_tls.ssl_set_fd && g_tls.ssl_connect &&
        g_tls.ssl_write && g_tls.ssl_read && g_tls.ssl_shutdown &&
        g_tls.ssl_free && g_tls.ctx_free) {
        g_tls.ready = 1;
    }
}

static const ArcaTlsApi* load_tls_api(void) {
    pthread_once(&g_tls_once, init_tls_api);
    return g_tls.ready ? &g_tls : NULL;
}

static int parse_http_url(const char* url, char* scheme, char* host, int* port, char* path) {
    if (!url || str_has_crlf(url)) return 0;
    snprintf(scheme, 16, "http");
    *port = 80;
    snprintf(path, 512, "/");
    const char* p = strstr(url, "://");
    if (!p) return 0;
    size_t slen = (size_t)(p - url);
    if (slen >= 16) return 0;
    memcpy(scheme, url, slen);
    scheme[slen] = '\0';
    if (strcmp(scheme, "http") != 0 && strcmp(scheme, "https") != 0) return 0;
    p += 3;
    if (strcmp(scheme, "https") == 0) *port = 443;

    const char* slash = strchr(p, '/');
    char hp[256];
    if (slash) {
        size_t hlen = (size_t)(slash - p);
        if (hlen >= sizeof(hp)) hlen = sizeof(hp) - 1;
        memcpy(hp, p, hlen);
        hp[hlen] = '\0';
        snprintf(path, 512, "%s", slash);
    } else snprintf(hp, sizeof(hp), "%s", p);

    char* colon = strchr(hp, ':');
    if (colon) { *colon = '\0'; *port = atoi(colon + 1); }
    snprintf(host, 256, "%s", hp);
    return host[0] != '\0';
}

// Returns "<status>\n<body>" or "" on connection error. If stream_fd >= 0 and status 2xx, streams SSE to stream_fd.
const char* arca_web_http_call(const char* url, const char* method, const char* headers, const char* body, int32_t stream_fd) {
    static char* g_resp_buf = NULL;
    if (g_resp_buf) { free(g_resp_buf); g_resp_buf = NULL; }

    char scheme[16], host[256], path[512];
    int port = 80;
    if (!url || str_has_crlf(method) || !headers_block_safe(headers) || !parse_http_url(url, scheme, host, &port, path)) return "";
    if (port <= 0 || port > 65535) return "";

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char pstr[16]; snprintf(pstr, sizeof(pstr), "%d", port);
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return "";

    int fd = -1;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        if (addr_is_ssrf_blocked(rp->ai_addr)) continue;
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { 15, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return "";

    /* An HTTPS connection is only made to the host named in the URL, with a
     * certificate the system trust store accepts. Anything else fails. */
    const ArcaTlsApi* tls = NULL;
    ArcaSslCtx* ctx = NULL;
    ArcaSsl* ssl = NULL;
    if (strcmp(scheme, "https") == 0) {
        tls = load_tls_api();
        if (tls) {
            ctx = tls->ctx_new(tls->tls_client_method());
        }
        if (ctx) {
            tls->ctx_set_verify(ctx, ARCA_SSL_VERIFY_PEER, NULL);
            tls->ctx_set_default_verify_paths(ctx);
            ssl = tls->ssl_new(ctx);
        }
        if (ssl) {
            tls->ssl_ctrl(ssl, ARCA_SSL_CTRL_SET_TLSEXT_HOSTNAME, ARCA_TLSEXT_NAMETYPE_host_name, (void*)host);
            tls->ssl_set1_host(ssl, host);
        }
        if (!ssl || tls->ssl_set_fd(ssl, fd) != 1 || tls->ssl_connect(ssl) <= 0) {
            if (ssl && tls) tls->ssl_free(ssl);
            if (ctx && tls) tls->ctx_free(ctx);
            close(fd);
            return "";
        }
    }

    size_t blen = body ? strlen(body) : 0;
    size_t req_cap = 2048 + blen + (headers ? strlen(headers) : 0);
    char* req_str = (char*)malloc(req_cap);
    if (!req_str) { if (ssl) tls->ssl_free(ssl); if (ctx) tls->ctx_free(ctx); close(fd); return ""; }
    int hlen = snprintf(req_str, req_cap,
        "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n%s\r\n",
        method ? method : "POST", path, host, blen, headers ? headers : "");
    if (blen > 0) memcpy(req_str + hlen, body, blen);
    size_t total_req = (size_t)hlen + blen;

    size_t sent = 0;
    while (sent < total_req) {
        ssize_t n = ssl ? tls->ssl_write(ssl, req_str + sent, (int)(total_req - sent))
                        : send(fd, req_str + sent, total_req - sent, 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    free(req_str);

    size_t cap = 8192, total = 0;
    char* raw = (char*)malloc(cap);
    if (!raw) { if (ssl) tls->ssl_free(ssl); if (ctx) tls->ctx_free(ctx); close(fd); return ""; }
    int hdr_parsed = 0, status = 502;
    size_t hdr_end_pos = 0;
    char chunk[4096];
    while (1) {
        ssize_t n = ssl ? tls->ssl_read(ssl, chunk, sizeof(chunk)) : recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) break;
        if (total + (size_t)n + 1 >= cap) {
            cap = (total + (size_t)n + 1) * 2;
            char* grown = (char*)realloc(raw, cap);
            if (!grown) break;
            raw = grown;
        }
        memcpy(raw + total, chunk, (size_t)n);
        total += (size_t)n;
        raw[total] = '\0';

        if (!hdr_parsed) {
            char* he = strstr(raw, "\r\n\r\n");
            if (he) {
                hdr_parsed = 1;
                hdr_end_pos = (size_t)(he - raw) + 4;
                sscanf(raw, "HTTP/%*s %d", &status);
                if (stream_fd >= 0 && status >= 200 && status < 300) {
                    const char* sse_hdr =
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n"
                        "Connection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n";
                    send(stream_fd, sse_hdr, strlen(sse_hdr), 0);
                    if (total > hdr_end_pos) send(stream_fd, raw + hdr_end_pos, total - hdr_end_pos, 0);
                }
            }
        } else if (stream_fd >= 0 && status >= 200 && status < 300) {
            send(stream_fd, chunk, (size_t)n, 0);
        }
    }
    if (ssl) { tls->ssl_shutdown(ssl); tls->ssl_free(ssl); }
    if (ctx) tls->ctx_free(ctx);
    close(fd);
    if (stream_fd >= 0 && hdr_parsed && status >= 200 && status < 300) {
        close(stream_fd);
    }

    if (!hdr_parsed) { free(raw); return ""; }
    size_t out_len = total - hdr_end_pos;
    g_resp_buf = (char*)malloc(out_len + 32);
    int prefix_len = snprintf(g_resp_buf, 32, "%d\n", status);
    memcpy(g_resp_buf + prefix_len, raw + hdr_end_pos, out_len);
    g_resp_buf[prefix_len + out_len] = '\0';
    free(raw);
    return g_resp_buf;
}
