#ifndef NEXUS_PROTOCOL_OPTIONS_H
#define NEXUS_PROTOCOL_OPTIONS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "protocol_inline.h"

#ifdef __cplusplus
extern "C" {
#endif

/* All option views, callbacks and file contents are borrowed for one
   synchronous configuration call on its calling thread. Copy only what the
   configuration needs to retain. Only separately acquired counter handles
   outlive this call. Text is length-delimited and may contain NUL bytes. */
typedef struct nx_option_text {
    const char *data;
    size_t size;
} nx_option_text;

#define NX_OPTION_NULL   0u
#define NX_OPTION_STRING 1u
#define NX_OPTION_BOOL   2u
#define NX_OPTION_INT    3u
#define NX_OPTION_UINT   4u
#define NX_OPTION_FLOAT  5u
#define NX_OPTION_NUMBER 6u /* text, exact spelling outside native range */
#define NX_OPTION_NO_FILE SIZE_MAX

/* A missing type annotation has tag.data == NULL. Integer kinds preserve
   the parser's signedness. boolean is either zero or one. */
typedef struct nx_option_value {
    uint32_t kind;
    nx_option_text tag;
    size_t file; /* trusted file index, or NX_OPTION_NO_FILE */
    union {
        nx_option_text text;
        uint64_t u64;
        int64_t i64;
        double real;
        uint32_t boolean;
    };
} nx_option_value;

typedef struct nx_option_property {
    nx_option_text name;
    nx_option_value value;
} nx_option_property;

/* Arrays preserve configuration order and repeated nodes. A nonempty
   unstructured input is a single unnamed node with one string argument.
   Reject unknown fields and duplicates that the schema does not allow. */
typedef struct nx_option_node {
    nx_option_text name, tag;
    const nx_option_value *arguments;
    size_t argument_count;
    const nx_option_property *properties;
    size_t property_count;
    const struct nx_option_node *children;
    size_t child_count;
} nx_option_node;

#define NX_PASSWORDS_ABI 1u
#define NX_SHA224 1u
#define NX_SHA256 2u

/* Hash an assigned private file after stripping one terminal LF or CRLF.
   Remaining length must be 1..4096. Output length must match the algorithm.
   The derived bytes are secrets too. Wipe them on every exit path. */
typedef struct nx_passwords_v1 {
    uint32_t version, size;
    const void *context;
    size_t count;
    int (*digest)(const void *context, size_t index, uint32_t algorithm, uint8_t *out, size_t length);
} nx_passwords_v1;

NX_SDK_INLINE int nx_passwords_valid(const nx_passwords_v1 *p) {
    return p && p->version == NX_PASSWORDS_ABI && p->size >= sizeof(*p) &&
           p->count && p->context && p->digest;
}

#define NX_COUNTER_ABI 1u

/* A durable, independently owned sidecar counter. A successful try_next
   returns 0 and the previous value after committing the increment. It
   returns 1 for lock contention or -1 on failure. File I/O is synchronous.
   Call release exactly once, after all users have drained, even if later
   configuration steps fail. Neither callback borrows the options table. */
typedef struct nx_counter_v1 {
    uint32_t version, size;
    void *context;
    int (*try_next)(void *context, uint64_t *value);
    void (*release)(void *context);
} nx_counter_v1;

#define NX_OPTIONS_ABI 1u
#define NX_OPTION_INVALID 1u
#define NX_OPTION_CONFLICT 2u

typedef struct nx_options_v1 {
    uint32_t version, size;
    const nx_option_node *nodes;
    size_t count;
    const nx_passwords_v1 *passwords; /* NULL without assigned files */
    void *context; /* opaque, only for the callbacks below */
    /* Raw bytes of a private file assigned by a *-file option. The host
       never accepts a caller-supplied path. Digest-only sources reject
       this operation. Returns zero on success. */
    int (*read_file)(void *context, size_t index, nx_option_text *contents);
    /* Report one schema field name, never a message, path or value. */
    void (*invalid_field)(void *context, nx_option_text field, uint32_t reason);
    /* Optional tail. Open the counter for an assigned private file and a
       simple name containing only alphanumerics, underscores or hyphens.
       The initial value is a floor. Opening never advances the counter. */
    int (*open_counter)(void *context, size_t index, nx_option_text name,
                        uint64_t initial, nx_counter_v1 *counter);
    /* Optional TCP outbound server as configured, before DNS resolution.
       Borrowed for this factory call. This is the carrier's peer, not
       the destination of a proxied stream. The port is in host order. */
    nx_option_text server_host;
    uint16_t server_port;
} nx_options_v1;

NX_SDK_INLINE int nx_options_valid(const nx_options_v1 *o) {
    return o && o->version == NX_OPTIONS_ABI &&
           o->size >= offsetof(nx_options_v1, invalid_field) + sizeof(o->invalid_field) &&
           (!o->count || o->nodes) && o->count <= SIZE_MAX / sizeof(nx_option_node) &&
           (!o->passwords || nx_passwords_valid(o->passwords));
}

NX_SDK_INLINE int nx_options_has_server(const nx_options_v1 *o) {
    return nx_options_valid(o) &&
           o->size >= offsetof(nx_options_v1, server_port) + sizeof(o->server_port) &&
           o->server_host.data && o->server_host.size && o->server_host.size <= 253 && o->server_port;
}

NX_SDK_INLINE int nx_options_file(const nx_options_v1 *o, const nx_option_value *value,
                                  nx_option_text *contents) {
    if (!contents) return -1;
    contents->data = NULL;
    contents->size = 0;
    if (!nx_options_valid(o) || !o->read_file || !o->passwords ||
        !value || value->kind != NX_OPTION_STRING || value->file >= o->passwords->count) return -1;
    return o->read_file(o->context, value->file, contents);
}

/* Same printable ASCII and terminal newline convention as the platform
   password reader. For binary secrets use nx_options_file directly. */
NX_SDK_INLINE int nx_options_password(const nx_options_v1 *o, const nx_option_value *value,
                                      nx_option_text *contents) {
    nx_option_text bytes;
    if (!contents) return -1;
    contents->data = NULL;
    contents->size = 0;
    if (nx_options_file(o, value, &bytes) || !bytes.data) return -1;
    if (bytes.size && bytes.data[bytes.size - 1] == '\n') --bytes.size;
#ifdef _WIN32
    if (bytes.size && bytes.data[bytes.size - 1] == '\r') --bytes.size;
#endif
    if (!bytes.size || bytes.size > 255) return -1;
    for (size_t i = 0; i < bytes.size; ++i)
        if ((unsigned char)bytes.data[i] < 32 || (unsigned char)bytes.data[i] > 126) return -1;
    *contents = bytes;
    return 0;
}

NX_SDK_INLINE int nx_options_counter(const nx_options_v1 *o, const nx_option_value *value,
                                     const char *name, uint64_t initial, nx_counter_v1 *counter) {
    if (!nx_options_valid(o) ||
        o->size < offsetof(nx_options_v1, open_counter) + sizeof(o->open_counter) ||
        !o->open_counter || !o->passwords || !name || !counter ||
        !value || value->kind != NX_OPTION_STRING || value->file >= o->passwords->count) return -1;
    nx_option_text key = {name, strlen(name)};
    nx_counter_v1 result = {NX_COUNTER_ABI, sizeof(nx_counter_v1), NULL, NULL, NULL};
    if (o->open_counter(o->context, value->file, key, initial, &result)) return -1;
    if (result.version != NX_COUNTER_ABI || result.size < sizeof(result) ||
        !result.context || !result.try_next || !result.release) return -1;
    *counter = result;
    return 0;
}

NX_SDK_INLINE int nx_options_error_at(const nx_options_v1 *o, nx_option_text field) {
    if (nx_options_valid(o) && o->invalid_field) o->invalid_field(o->context, field, NX_OPTION_INVALID);
    return -1;
}

NX_SDK_INLINE int nx_options_error(const nx_options_v1 *o, const char *field) {
    nx_option_text name = {field, field ? strlen(field) : 0};
    return nx_options_error_at(o, name);
}

/* A shared credential is already bound with an incompatible policy. */
NX_SDK_INLINE int nx_options_conflict(const nx_options_v1 *o, const char *field) {
    nx_option_text name = {field, field ? strlen(field) : 0};
    if (nx_options_valid(o) && o->invalid_field) o->invalid_field(o->context, name, NX_OPTION_CONFLICT);
    return -1;
}

#ifdef __cplusplus
}
#endif
#endif
