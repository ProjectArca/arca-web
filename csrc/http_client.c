#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netdb.h>

static int parse_url_parts(const char* url, char* host, size_t hcap, char* port, size_t pcap, char* path, size_t pathcap) {
    if (!url) return -1;
    const char* p = strncmp(url, "http://", 7) == 0 ? (url + 7) : url;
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
    if (parse_url_parts(url, host, sizeof(host), port, sizeof(port), path, sizeof(path)) != 0) return -1;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    int ufd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        ufd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (ufd >= 0 && connect(ufd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        if (ufd >= 0) close(ufd);
        ufd = -1;
    }
    freeaddrinfo(res);
    if (ufd < 0) return -1;

    size_t blen = body ? strlen(body) : 0;
    char req[2048];
    int rlen = snprintf(req, sizeof(req),
        "%s %s HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        method ? method : "POST", path, host, port, blen);
    if (rlen > 0) write(ufd, req, (size_t)rlen);
    if (blen > 0) write(ufd, body, blen);

    char chunk[4096];
    ssize_t n;
    while ((n = read(ufd, chunk, sizeof(chunk))) > 0) {
        if (write(client_fd, chunk, (size_t)n) < 0) break;
    }
    close(ufd);
    return 0;
}
