#ifndef ARCA_WEB_HTTP_SERVER_H
#define ARCA_WEB_HTTP_SERVER_H
/*
 * Shared declarations of arca-web's C core:
 *   http_server.c  request loop (bind / next request / request accessors)
 *   http_reply.c   replies, file helpers and the JSON / URL string helpers
 *   http_router.c  the older callback router (arca_web_listen)
 *   http_parser.c  request-line and query-string parsing
 *   http_client.c  outbound HTTP and HTTPS
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Largest request body the server reads; larger requests get a 413 reply. */
#define ARCA_WEB_MAX_BODY (64u * 1024u * 1024u)
/* Largest request head (request line plus headers). */
#define ARCA_WEB_MAX_HEAD (64u * 1024u)
/* A client must send its head and then its body within this many milliseconds. */
#define ARCA_WEB_RECV_TIMEOUT_MS 15000
/* A reply is abandoned when the client stops reading for this long. */
#define ARCA_WEB_SEND_TIMEOUT_MS 30000

typedef struct {
    int fd;
    char method[16];
    char path[2048];
    char query[2048];
    char headers[8192];
    uint8_t* raw;
    const char* body;
    size_t body_len;
    bool keep_alive;
} ArcaWebRequest;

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

/* http_server.c */
int64_t arca_web_bind(int32_t port);
int64_t arca_web_next_request(int64_t srv_h);
const char* arca_web_req_method(int64_t req_h);
const char* arca_web_req_path(int64_t req_h);
const char* arca_web_req_query(int64_t req_h, const char* key);
const char* arca_web_req_header(int64_t req_h, const char* name);
const char* arca_web_req_body(int64_t req_h);
int64_t arca_web_req_body_len(int64_t req_h);
int32_t arca_web_req_fd(int64_t req_h);
const char* arca_web_mime_type(const char* path);

/* http_reply.c */
int32_t arca_web_reply_headers(int64_t req_h, int32_t status, const char* content_type,
                               const char* extra_headers, const char* body);
int32_t arca_web_reply(int64_t req_h, int32_t status, const char* content_type, const char* body);
int32_t arca_web_reply_file(int64_t req_h, int32_t status, const char* content_type,
                            const char* extra_headers, const char* file_path);
int64_t arca_web_write_req_body_file(int64_t req_h, const char* file_path);
int64_t arca_web_concat_files(const char* part_paths_nl, const char* out_path);
const char* arca_web_json_get(const char* json, const char* key);
const char* arca_web_json_escape(const char* s);
const char* arca_web_url_decode(const char* s);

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
