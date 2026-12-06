/* Segment radix-tree router supporting static edges, :param, and *wildcard. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include "http_server.h"

#define ARCA_RADIX_METHODS 8
#define ARCA_RADIX_MAX_PARAMS 16

typedef struct RadixNode {
    char* segment;
    int32_t has_handlers;
    int64_t handlers[ARCA_RADIX_METHODS]; /* -1 unset */
    struct RadixNode** children;
    size_t child_count;
    size_t child_cap;
    struct RadixNode* param_child;
    char* param_name;
    struct RadixNode* wild_child;
    char* wild_name;
} RadixNode;

typedef struct {
    char keys[ARCA_RADIX_MAX_PARAMS][64];
    char vals[ARCA_RADIX_MAX_PARAMS][512];
    int count;
} RadixMatchParams;

static __thread RadixMatchParams g_tls_params;

static int method_slot(const char* method) {
    if (!method || strcmp(method, "*") == 0) return 7;
    if (strcasecmp(method, "GET") == 0) return 0;
    if (strcasecmp(method, "POST") == 0) return 1;
    if (strcasecmp(method, "PUT") == 0) return 2;
    if (strcasecmp(method, "PATCH") == 0) return 3;
    if (strcasecmp(method, "DELETE") == 0) return 4;
    if (strcasecmp(method, "OPTIONS") == 0) return 5;
    if (strcasecmp(method, "HEAD") == 0) return 6;
    return 7;
}

static RadixNode* radix_new_node(const char* seg, size_t len) {
    RadixNode* n = (RadixNode*)calloc(1, sizeof(RadixNode));
    if (!n) return NULL;
    if (seg) {
        n->segment = (char*)malloc(len + 1);
        if (n->segment) {
            memcpy(n->segment, seg, len);
            n->segment[len] = '\0';
        }
    }
    for (int i = 0; i < ARCA_RADIX_METHODS; i++) n->handlers[i] = -1;
    return n;
}

static void radix_free_node(RadixNode* n) {
    if (!n) return;
    free(n->segment);
    free(n->param_name);
    free(n->wild_name);
    for (size_t i = 0; i < n->child_count; i++) radix_free_node(n->children[i]);
    free(n->children);
    radix_free_node(n->param_child);
    radix_free_node(n->wild_child);
    free(n);
}

static RadixNode* radix_add_static_child(RadixNode* cur, const char* seg, size_t len) {
    for (size_t i = 0; i < cur->child_count; i++) {
        RadixNode* ch = cur->children[i];
        if (ch->segment && strlen(ch->segment) == len && strncmp(ch->segment, seg, len) == 0) {
            return ch;
        }
    }
    if (cur->child_count == cur->child_cap) {
        size_t next_cap = cur->child_cap ? cur->child_cap * 2 : 4;
        RadixNode** grown = (RadixNode**)realloc(cur->children, next_cap * sizeof(RadixNode*));
        if (!grown) return NULL;
        cur->children = grown;
        cur->child_cap = next_cap;
    }
    RadixNode* ch = radix_new_node(seg, len);
    if (!ch) return NULL;
    cur->children[cur->child_count++] = ch;
    return ch;
}

int64_t arca_web_radix_create(void) {
    return (int64_t)(intptr_t)radix_new_node("", 0);
}

void arca_web_radix_free(int64_t tree_h) {
    radix_free_node((RadixNode*)(intptr_t)tree_h);
}

int32_t arca_web_radix_add(int64_t tree_h, const char* method, const char* pattern, int64_t route_id) {
    RadixNode* cur = (RadixNode*)(intptr_t)tree_h;
    if (!cur || !pattern || route_id < 0) return -1;

    const char* p = pattern;
    while (*p == '/') p++;
    while (*p) {
        const char* slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len > 0) {
            if (p[0] == '*') {
                if (!cur->wild_child) cur->wild_child = radix_new_node("*", 1);
                if (!cur->wild_child) return -1;
                free(cur->wild_name);
                cur->wild_name = strndup(len > 1 ? p + 1 : "wildcard", len > 1 ? len - 1 : 8);
                cur = cur->wild_child;
                break;
            } else if (p[0] == ':') {
                if (!cur->param_child) cur->param_child = radix_new_node(":", 1);
                if (!cur->param_child) return -1;
                free(cur->param_name);
                cur->param_name = strndup(len > 1 ? p + 1 : "id", len > 1 ? len - 1 : 2);
                cur = cur->param_child;
            } else {
                cur = radix_add_static_child(cur, p, len);
                if (!cur) return -1;
            }
        }
        if (!slash) break;
        p = slash + 1;
        while (*p == '/') p++;
    }

    int slot = method_slot(method);
    cur->handlers[slot] = route_id;
    cur->has_handlers = 1;
    return 0;
}

static const RadixNode* radix_lookup(const RadixNode* cur, const char* p, RadixMatchParams* out) {
    while (*p == '/') p++;
    if (!*p) {
        if (cur->has_handlers) return cur;
        if (cur->wild_child && cur->wild_child->has_handlers) {
            if (out->count < ARCA_RADIX_MAX_PARAMS) {
                snprintf(out->keys[out->count], 64, "%s", cur->wild_name ? cur->wild_name : "wildcard");
                out->vals[out->count][0] = '\0';
                out->count++;
            }
            return cur->wild_child;
        }
        return NULL;
    }

    const char* slash = strchr(p, '/');
    size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
    const char* rest = slash ? slash + 1 : p + seg_len;

    for (size_t i = 0; i < cur->child_count; i++) {
        const RadixNode* ch = cur->children[i];
        if (ch->segment && strlen(ch->segment) == seg_len && strncmp(ch->segment, p, seg_len) == 0) {
            int saved = out->count;
            const RadixNode* hit = radix_lookup(ch, rest, out);
            if (hit) return hit;
            out->count = saved;
        }
    }

    if (cur->param_child) {
        int saved = out->count;
        if (out->count < ARCA_RADIX_MAX_PARAMS) {
            snprintf(out->keys[out->count], 64, "%s", cur->param_name ? cur->param_name : "id");
            size_t copy_n = seg_len < 511 ? seg_len : 511;
            memcpy(out->vals[out->count], p, copy_n);
            out->vals[out->count][copy_n] = '\0';
            out->count++;
        }
        const RadixNode* hit = radix_lookup(cur->param_child, rest, out);
        if (hit) return hit;
        out->count = saved;
    }

    if (cur->wild_child && cur->wild_child->has_handlers) {
        if (out->count < ARCA_RADIX_MAX_PARAMS) {
            snprintf(out->keys[out->count], 64, "%s", cur->wild_name ? cur->wild_name : "wildcard");
            snprintf(out->vals[out->count], 512, "%s", p);
            out->count++;
        }
        return cur->wild_child;
    }
    return NULL;
}

int64_t arca_web_radix_match(int64_t tree_h, const char* method, const char* path) {
    const RadixNode* root = (const RadixNode*)(intptr_t)tree_h;
    g_tls_params.count = 0;
    if (!root || !path) return -1;
    const RadixNode* hit = radix_lookup(root, path, &g_tls_params);
    if (!hit) {
        g_tls_params.count = 0;
        return -1;
    }
    int slot = method_slot(method);
    if (hit->handlers[slot] >= 0) return hit->handlers[slot];
    if (hit->handlers[7] >= 0) return hit->handlers[7];
    return -2; /* Path matched, method not allowed (405) */
}

const char* arca_web_radix_param(const char* key) {
    if (!key) return "";
    for (int i = 0; i < g_tls_params.count; i++) {
        if (strcmp(g_tls_params.keys[i], key) == 0) return g_tls_params.vals[i];
    }
    return "";
}

int32_t arca_web_radix_param_count(void) {
    return g_tls_params.count;
}

#define ARCA_RADIX_MAX_FN_HANDLERS 256
#define ARCA_RADIX_FN_BASE 1000000LL
static void* g_fn_handlers[ARCA_RADIX_MAX_FN_HANDLERS];
static int g_fn_handler_count = 0;

int32_t arca_web_radix_add_fn(int64_t tree_h, const char* method, const char* pattern, void* handler) {
    if (!handler || g_fn_handler_count >= ARCA_RADIX_MAX_FN_HANDLERS) return -1;
    int idx = g_fn_handler_count++;
    g_fn_handlers[idx] = handler;
    return arca_web_radix_add(tree_h, method, pattern, ARCA_RADIX_FN_BASE + idx);
}

int32_t arca_web_radix_has_fn(int64_t route_id) {
    int64_t idx = route_id - ARCA_RADIX_FN_BASE;
    return (idx >= 0 && idx < g_fn_handler_count && g_fn_handlers[idx] != NULL) ? 1 : 0;
}

void* arca_web_radix_get_fn(int64_t route_id) {
    int64_t idx = route_id - ARCA_RADIX_FN_BASE;
    if (idx < 0 || idx >= g_fn_handler_count) return NULL;
    return g_fn_handlers[idx];
}
