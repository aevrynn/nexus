#ifndef NEXUS_PROTOCOL_CONTROL_HTTP_H
#define NEXUS_PROTOCOL_CONTROL_HTTP_H
#include "protocol_services.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_CONTROL_HTTP_EXTENSION "nexus.control_http"
#define NX_CONTROL_HTTP_ABI 1u
#define NX_CONTROL_HTTP_USERS 1u
#define NX_LISTENER_USERS_ABI 1u
#define NX_USER_NOT_FOUND 1
#define NX_USER_EXISTS 2
#define NX_USER_CREATE 1u
#define NX_USER_UPDATE 2u
#define NX_USER_KEEP_ENABLED 4u
#define NX_USER_KEEP_QUOTA 8u

/* Management only. All views, callbacks and contexts are borrowed for one
   synchronous dispatch on the control executor. Credentials are write-only.
   Counts describe the interval since clear. A clear never restores quota. */
typedef struct nx_user_snapshot {
    nx_option_text name;
    uint64_t byte_quota, up_bytes, down_bytes, up_packets, down_packets;
    uint32_t tcp_sessions, udp_sessions;
    int enabled;
} nx_user_snapshot;

/* Return zero to continue. Do not call back into the directory in a visit. */
typedef int (*nx_user_visit)(void *context, const nx_user_snapshot *user);
typedef struct nx_listener_users_v1 {
    uint32_t version, size;
    void *context;
    /* 1..255 printable ASCII bytes (0x21..0x7e), excluding slash.
       A 1..32 byte credential is copied on success. Quota zero is unlimited.
       A replacement retains usage. Only a changed key retires its token.
       Use NX_USER_CREATE to reject duplicates (NX_USER_EXISTS), NX_USER_UPDATE
       to require an existing name (NX_USER_NOT_FOUND), or zero for either.
       Only NX_USER_UPDATE accepts NX_USER_KEEP_ENABLED / NX_USER_KEEP_QUOTA.
       The corresponding input is ignored and the existing value retained. */
    int (*upsert)(void *context, nx_option_text name, const uint8_t *credential,
                  size_t length, int enabled, uint64_t byte_quota, uint32_t mode);
    /* Remove and single-user scan return NX_USER_NOT_FOUND on a miss.
       Return zero on success, a positive condition above or a negative error. */
    int (*remove)(void *context, nx_option_text name);
    /* Empty name selects every account. A nonzero clear stages the observed
       counters until a successful 2xx reply and dispatch. Later traffic
       remains visible. No second clear or mutation after staging a clear. */
    int (*scan)(void *context, nx_option_text name, int clear, void *visitor, nx_user_visit visit);
} nx_listener_users_v1;

NX_SDK_INLINE int nx_listener_users_valid(const nx_listener_users_v1 *p) {
    return p && p->version == NX_LISTENER_USERS_ABI &&
           p->size >= offsetof(nx_listener_users_v1, scan) + sizeof(p->scan) &&
           p->upsert && p->remove && p->scan;
}

/* The host has matched a path segment boundary and authenticated the
   request. path is the raw suffix starting with '/', or '/' at the mount.
   query excludes '?'. Header fields and credentials are never forwarded.
   json accepts an object, rejects unknown and duplicate fields, and decodes
   requested nx_service_scalar values into caller-owned storage.
   Call reply exactly once. It copies the JSON bytes before returning.
   Status 204 requires an empty body. Return NX_READY only after success. */
typedef struct nx_control_http_request {
    uint32_t version, size;
    nx_option_text method, path, query, body;
    const nx_listener_users_v1 *users;
    int (*json)(nx_option_text document, nx_service_scalar *fields, size_t count);
    void *context;
    int (*reply)(void *context, uint32_t status, nx_option_text json);
    size_t max_reply_bytes; /* upper bound including HTTP headers, zero if unlimited */
} nx_control_http_request;

NX_SDK_INLINE int nx_control_http_request_valid(const nx_control_http_request *r) {
    return r && r->version == NX_CONTROL_HTTP_ABI &&
           r->size >= offsetof(nx_control_http_request, max_reply_bytes) + sizeof(r->max_reply_bytes) &&
           r->json && r->reply;
}

/* Alternative NX_SERVICE role. No independent listener or lifecycle.
   A stateless handler omits prepare and accepts no options. Otherwise
   prepare borrows the assigned options and returns a configuration owned
   by the root release callback. It must have no externally visible effects.
   The host checks requested capabilities against each explicit mount. */
typedef struct nx_control_http_v1 {
    uint32_t version, size, flags;
    void *(*prepare)(const nx_options_v1 *options);
    int (*dispatch)(const void *configuration, const nx_control_http_request *request);
} nx_control_http_v1;

NX_SDK_INLINE const nx_control_http_v1 *nx_protocol_control_http(const nx_protocol_v4 *api) {
    return (const nx_control_http_v1 *)nx_protocol_extension(api, NX_CONTROL_HTTP_EXTENSION, NX_CONTROL_HTTP_ABI);
}

NX_SDK_INLINE int nx_control_http_valid(const nx_control_http_v1 *p) {
    return p && p->version == NX_CONTROL_HTTP_ABI &&
           p->size >= offsetof(nx_control_http_v1, dispatch) + sizeof(p->dispatch) &&
           !(p->flags & ~NX_CONTROL_HTTP_USERS) && p->dispatch;
}

#ifdef __cplusplus
}
#endif
#endif
