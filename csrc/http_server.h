#ifndef ARCA_WEB_HTTP_SERVER_H
#define ARCA_WEB_HTTP_SERVER_H
/*
 * Shared declarations of arca-web's C core:
 *   http_server.c   kqueue/epoll loop, accept, request accessors, arena auto-reset
 *   http_reply.c    replies, file helpers, embedded assets, JSON / URL helpers
 *   radix_router.c  trie/radix-tree router (:param, *wildcard, method dispatch)
 *   middleware.c    rate limiter, server-side SSE helpers, JSON builder, context state
 *   http_router.c   older callback router (arca_web_listen)
 *   http_parser.c   request-line and query-string parsing
 *   http_client.c   outbound HTTP and HTTPS
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARCA_WEB_MAX_BODY (64u * 1024u * 1024u)
#define ARCA_WEB_MAX_HEAD (16u * 1024u)
#define ARCA_WEB_RECV_TIMEOUT_MS 15000
#define ARCA_WEB_SEND_TIMEOUT_MS 30000

typedef struct {
    int fd;
    char method[16];
    char path[2048];
    char query[2048];
    char headers[8192];
    char peer_ip[64];
    char extra_headers[2048];
    int32_t handled;
    int32_t last_status;
    uint8_t* raw;
    const char* body;
    size_t body_len;
    bool keep_alive;
    bool raw_heap;
} ArcaWebRequest;

typedef int32_t (*ArcaWebDispatchFn)(int64_t req_h, void* handler);

typedef const char* (*ArcaWebRouteCallback)(const char* method, const char* path,
                                             const char* body, int32_t* out_status);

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

/* Runtime request arena */
extern void* arca_request_arena(void);
extern char* arca_arena_strdup(void* arena_ptr, const char* s);
extern void arca_request_arena_reset(void);

/* http_server.c */
int64_t arca_web_now_ms(void);
int64_t arca_web_bind(int32_t port);
int64_t arca_web_next_request(int64_t srv_h);
int64_t arca_web_next_request_timeout(int64_t srv_h, int32_t timeout_ms);
int32_t arca_web_read_request_tls(int fd, ArcaWebRequest* out_req);
int32_t arca_web_server_sfd(int64_t srv_h);
int32_t arca_web_server_kq(int64_t srv_h);
int32_t arca_web_server_port(int64_t srv_h);
int32_t arca_web_serve_multicore(int64_t srv_h, int64_t tree_h, ArcaWebDispatchFn cb, int32_t num_workers);
const char* arca_web_req_method(int64_t req_h);
const char* arca_web_req_path(int64_t req_h);
const char* arca_web_req_query(int64_t req_h, const char* key);
const char* arca_web_req_header(int64_t req_h, const char* name);
const char* arca_web_req_body(int64_t req_h);
int64_t arca_web_req_body_len(int64_t req_h);
int32_t arca_web_req_fd(int64_t req_h);
const char* arca_web_req_peer_ip(int64_t req_h);
const char* arca_web_mime_type(const char* path);

/* http_reply.c */
int32_t arca_web_reply_headers(int64_t req_h, int32_t status, const char* content_type,
                               const char* extra_headers, const char* body);
int32_t arca_web_reply(int64_t req_h, int32_t status, const char* content_type, const char* body);
int32_t arca_web_reply_file(int64_t req_h, int32_t status, const char* content_type,
                            const char* extra_headers, const char* file_path);
int32_t arca_web_reply_bytes(int64_t req_h, int32_t status, const char* content_type,
                             const char* extra_headers, const uint8_t* data, size_t len);
int64_t arca_web_write_req_body_file(int64_t req_h, const char* file_path);
int64_t arca_web_concat_files(const char* part_paths_nl, const char* out_path);
const char* arca_web_json_get(const char* json, const char* key);
const char* arca_web_json_escape(const char* s);
const char* arca_web_url_decode(const char* s);

/* radix_router.c */
int64_t arca_web_radix_create(void);
int32_t arca_web_radix_add(int64_t tree_h, const char* method, const char* pattern, int64_t route_id);
int32_t arca_web_radix_add_fn(int64_t tree_h, const char* method, const char* pattern, void* handler);
int32_t arca_web_radix_has_fn(int64_t route_id);
void* arca_web_radix_get_fn(int64_t route_id);
int64_t arca_web_radix_match(int64_t tree_h, const char* method, const char* path);
const char* arca_web_radix_param(const char* key);
int32_t arca_web_radix_param_count(void);
void arca_web_radix_free(int64_t tree_h);

/* middleware.c */
int64_t arca_web_rl_create(int32_t max_req, int64_t window_ms);
int32_t arca_web_rl_allow(int64_t rl_h, const char* key);
int32_t arca_web_rl_remaining(int64_t rl_h, const char* key);
void arca_web_rl_free(int64_t rl_h);
int32_t arca_web_sse_begin(int64_t req_h);
int32_t arca_web_sse_send(int64_t req_h, const char* event, const char* data);
int32_t arca_web_sse_close(int64_t req_h);
int32_t arca_web_reply_embedded(int64_t req_h, const char* path);
int32_t arca_web_req_is_handled(int64_t req_h);
int32_t arca_web_req_last_status(int64_t req_h);
void arca_web_req_mark_handled(int64_t req_h, int32_t status);
void arca_web_req_add_header(int64_t req_h, const char* line);
const char* arca_web_arena_str(const char* s);
int64_t arca_web_arena(void);
void arca_web_arena_reset(void);
int64_t arca_web_json_buf_new(void);
void arca_web_json_buf_str(int64_t jb_h, const char* key, const char* val);
void arca_web_json_buf_i64(int64_t jb_h, const char* key, int64_t val);
void arca_web_json_buf_bool(int64_t jb_h, const char* key, int32_t val);
void arca_web_json_buf_raw(int64_t jb_h, const char* key, const char* raw_json);
const char* arca_web_json_buf_finish(int64_t jb_h);

/* http_router.c */
int32_t arca_web_listen(const char* host, int32_t port);
int32_t arca_web_register_route(const char* method, const char* pattern, ArcaWebRouteCallback cb);

/* http_parser.c */
int32_t arca_web_parse_http(const char* raw, size_t raw_len, ArcaParsedRequest* out);
const char* arca_web_query_get(const char* url, const char* key);

/* http_client.c */
int32_t arca_web_client_stream_forward(int32_t client_fd, const char* url, const char* method,
                                       const char* body);
const char* arca_web_http_call(const char* url, const char* method, const char* headers,
                               const char* body, int32_t stream_fd);

#ifdef __cplusplus
}
#endif
#endif
