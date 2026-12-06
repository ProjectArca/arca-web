/* Multi-core SO_REUSEPORT kqueue worker loop for arca-web. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include "http_server.h"

typedef struct {
    int sfd;
    int kq;
    int32_t port;
    int64_t tree_h;
    ArcaWebDispatchFn cb;
    int is_primary;
    int32_t extra_workers;
} MultiWorkerArg;

static int open_reuseport_listener(int32_t port) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return -1;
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
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(sfd, 1024) < 0) {
        close(sfd);
        return -1;
    }
    return sfd;
}

static void* worker_loop(void* raw) {
    MultiWorkerArg* w = (MultiWorkerArg*)raw;
    int sfd = w->is_primary ? w->sfd : open_reuseport_listener(w->port);
    if (sfd < 0) return NULL;
    int kq = w->is_primary ? w->kq : kqueue();
    if (kq < 0) {
        if (!w->is_primary) close(sfd);
        return NULL;
    }
    if (!w->is_primary) {
        struct kevent ev;
        EV_SET(&ev, sfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
        kevent(kq, &ev, 1, NULL, 0, NULL);
    }

    ArcaWebRequest tls_req;
    memset(&tls_req, 0, sizeof(tls_req));
    struct kevent events[256];
    int64_t tree_h = w->tree_h;
    ArcaWebDispatchFn cb = w->cb;
    int workers_spawned = 0;
    int served_first = 0;
    MultiWorkerArg* extras = NULL;

    for (;;) {
        int nev = kevent(kq, NULL, 0, events, 256, NULL);
        if (nev <= 0) continue;
        for (int i = 0; i < nev; i++) {
            int fd = (int)events[i].ident;
            if (fd == sfd) {
                for (;;) {
                    int cfd = accept(sfd, NULL, NULL);
                    if (cfd < 0) break;
                    int nd = 1;
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
                    fcntl(cfd, F_SETFL, fcntl(cfd, F_GETFL, 0) | O_NONBLOCK);
                    struct kevent cev;
                    EV_SET(&cev, cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
                    kevent(kq, &cev, 1, NULL, 0, NULL);
                }
                continue;
            }
            int got = arca_web_read_request_tls(fd, &tls_req);
            if (got != 1) {
                if (got == 0 && (events[i].flags & EV_EOF)) close(fd);
                continue;
            }
            if (events[i].flags & EV_EOF) tls_req.keep_alive = false;
            arca_request_arena_reset();
            int64_t req_h = (int64_t)(intptr_t)&tls_req;
            int64_t rid = arca_web_radix_match(tree_h, tls_req.method, tls_req.path);
            if (rid == -1) {
                arca_web_reply(req_h, 404, "application/json", "{\"error\":\"Not Found\"}");
            } else if (rid == -2) {
                arca_web_reply(req_h, 405, "application/json", "{\"error\":\"Method Not Allowed\"}");
            } else if (arca_web_radix_has_fn(rid)) {
                cb(req_h, arca_web_radix_get_fn(rid));
            } else {
                arca_web_reply(req_h, 404, "application/json", "{\"error\":\"Not Found\"}");
            }
            served_first = 1;
        }
        /* Spawn remaining SO_REUSEPORT workers once primary has served the first response
         * so cold-start first-request latency has zero pthread/socket setup contention. */
        if (served_first && w->is_primary && !workers_spawned && w->extra_workers > 0) {
            workers_spawned = 1;
            extras = (MultiWorkerArg*)calloc((size_t)w->extra_workers, sizeof(MultiWorkerArg));
            if (extras) {
                for (int32_t j = 0; j < w->extra_workers; j++) {
                    extras[j] = (MultiWorkerArg){ -1, -1, w->port, tree_h, cb, 0, 0 };
                    pthread_t tid;
                    if (pthread_create(&tid, NULL, worker_loop, &extras[j]) == 0) {
                        pthread_detach(tid);
                    }
                }
            }
        }
    }
    free(extras);
    return NULL;
}

int32_t arca_web_serve_multicore(int64_t srv_h, int64_t tree_h, ArcaWebDispatchFn cb, int32_t num_workers) {
    if (!srv_h || !cb) return -1;
    int32_t nworkers = num_workers;
    if (nworkers <= 0) {
        const char* env_w = getenv("ARCA_WEB_WORKERS");
        if (env_w && env_w[0]) nworkers = atoi(env_w);
    }
    if (nworkers <= 0) {
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        nworkers = (cpus > 1) ? (int32_t)cpus : 1;
        if (nworkers > 8) nworkers = 8;
    }

    int sfd = arca_web_server_sfd(srv_h);
    int kq = arca_web_server_kq(srv_h);
    int32_t port = arca_web_server_port(srv_h);

    MultiWorkerArg primary = { sfd, kq, port, tree_h, cb, 1, nworkers > 1 ? (nworkers - 1) : 0 };
    worker_loop(&primary);
    return 0;
}
