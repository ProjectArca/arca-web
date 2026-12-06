#ifndef ARCA_WEB_POLL_H
#define ARCA_WEB_POLL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int fd;
    int is_eof;
} WebPollEvent;

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/event.h>
#include <time.h>

static inline int web_poll_create(void) { return kqueue(); }

static inline int web_poll_add(int pfd, int fd) {
    struct kevent ev;
    EV_SET(&ev, fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    return kevent(pfd, &ev, 1, NULL, 0, NULL);
}

static inline int web_poll_wait(int pfd, WebPollEvent* out, int max_ev, int timeout_ms) {
    struct kevent kev[256];
    int cap = max_ev > 256 ? 256 : max_ev;
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000L);
        tsp = &ts;
    }
    int n = kevent(pfd, NULL, 0, kev, cap, tsp);
    for (int i = 0; i < n; i++) {
        out[i].fd = (int)kev[i].ident;
        out[i].is_eof = (kev[i].flags & EV_EOF) != 0;
    }
    return n;
}
#elif defined(__linux__)
#include <sys/epoll.h>

static inline int web_poll_create(void) { return epoll_create1(0); }

static inline int web_poll_add(int pfd, int fd) {
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP;
    ev.data.fd = fd;
    return epoll_ctl(pfd, EPOLL_CTL_ADD, fd, &ev);
}

static inline int web_poll_wait(int pfd, WebPollEvent* out, int max_ev, int timeout_ms) {
    struct epoll_event eev[256];
    int cap = max_ev > 256 ? 256 : max_ev;
    int n = epoll_wait(pfd, eev, cap, timeout_ms);
    for (int i = 0; i < n; i++) {
        out[i].fd = eev[i].data.fd;
        out[i].is_eof = (eev[i].events & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) != 0;
    }
    return n;
}
#else
#error "Unsupported OS for web_poll.h (requires kqueue or epoll)"
#endif

#endif
