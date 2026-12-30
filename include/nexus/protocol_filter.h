#ifndef NEXUS_PROTOCOL_FILTER_H
#define NEXUS_PROTOCOL_FILTER_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NX_FILTER_CODEC 262144u
#define NX_FILTER_ABI 1u
#define NX_FILTER_OK 0
#define NX_FILTER_IGNORE 1
#define NX_FILTER_CLOSED 2
#define NX_FILTER_LENGTH (-1)
#define NX_FILTER_VERSION (-2)
#define NX_FILTER_STATE (-3)
#define NX_FILTER_AUTH (-4)

/* One zero-initialized state per Snell direction. The caller owns the key,
   nonces and AEAD processing. Pass only authenticated seven-byte headers to
   read, except in raw mode. read transitions to BODY or EOF. Call finish
   after verifying the body, resume only after EOF. Discard the state on
   authentication errors. No pointers are retained. */
#define NX_SNELL_LEGACY 0u
#define NX_SNELL_SHAPED 1u
#define NX_SNELL_UNSHAPED 2u
#define NX_SNELL_RAW 3u
#define NX_SNELL_HEADER 0u
#define NX_SNELL_BODY 1u
#define NX_SNELL_EOF 2u
#define NX_SNELL_FAILED 3u

typedef struct nx_snell_state {
    uint32_t sequence, body_size;
    uint16_t padding, payload;
    uint8_t phase;
} nx_snell_state;

typedef struct nx_snell_filter {
    int (*write)(nx_snell_state *, uint32_t mode, uint8_t *header, size_t padding, size_t payload);
    int (*read)(nx_snell_state *, uint32_t mode, const uint8_t *header);
    int (*finish)(nx_snell_state *, size_t body_size);
    int (*resume)(nx_snell_state *);
} nx_snell_filter;

/* The host supplies one seeded running HMAC context per direction.
   For writes, generate and chain a four-byte tag. For reads, verify
   the borrowed tag and chain it only on success. Return zero on success.
   A failed verification invalidates that context. During cutover supply
   a temporary clone and commit it only on NX_FILTER_OK. */
typedef int (*nx_shadowtls_sign)(void *, const uint8_t *, size_t, uint8_t *tag);
typedef int (*nx_shadowtls_verify)(void *, const uint8_t *, size_t, const uint8_t *tag, int chain);
typedef struct nx_shadowtls_filter {
    /* Writes complete records into a disjoint buffer of length
       size + 9 * ceil(size / 16384). No storage survives the call. */
    int (*write)(void *context, nx_shadowtls_sign, const uint8_t *input, size_t size,
                 uint8_t *output, size_t capacity);
    /* A successful read exposes the input after its nine-byte prefix.
       Optional ignore checks remaining handshake records before data.
       Discard ignore once a data record is accepted. */
    int (*read)(void *context, void *ignore, nx_shadowtls_verify, const uint8_t *record,
                size_t size, int cutover);
} nx_shadowtls_filter;

/* Prepare once per listener or outbound. Strings are borrowed, NUL-terminated
   and valid only during setup. No file is opened by prepare. NULL user_file
   means absent. An explicit zero capacity means unlimited. On failure the
   returned diagnostic has static storage and the output is unchanged. */
#define NX_SNELL_PLAN_ABI 1u
#define NX_SNELL_OBFS_NONE 0u
#define NX_SNELL_OBFS_HTTP 1u
#define NX_SNELL_OBFS_TLS 2u
typedef struct nx_snell_user {
    const char *name, *user_file;
} nx_snell_user;
typedef struct nx_snell_options {
    uint32_t version, size, direction, wire_version, framing, obfs;
    const char *psk_file, *user_file;
    const nx_snell_user *users;
    size_t user_count;
    uint32_t replay_seconds, has_capacity;
    size_t capacity;
    const char *host, *obfs_host, *obfs_uri;
    uint16_t port;
    uint32_t timeout_ms, fast_open, reuse, has_bootstrap;
    size_t bootstrap;
} nx_snell_options;

/* The module chooses idle retention at setup. Active connections are not
   limited by this policy. A disabled pool has both fields zero. */
typedef struct nx_stream_policy {
    uint32_t idle_limit, idle_ms;
} nx_stream_policy;

/* A detour owns physical dialing. Otherwise an inherited direct route
   replaces the local Fast Open setting, including an explicit disable. */
#define NX_DIAL_PHYSICAL 0u
#define NX_DIAL_LAYERED 1u
#define NX_DIAL_FAST_OPEN 2u
#ifdef __cplusplus
static constexpr
#else
static inline
#endif
uint32_t nx_stream_carrier(int layered, int fast_open) {
    return layered ? NX_DIAL_LAYERED : fast_open ? NX_DIAL_FAST_OPEN : NX_DIAL_PHYSICAL;
}

typedef struct nx_snell_plan {
    uint32_t version, size;
    uint32_t framing, obfs, replay_capacity, ping_capacity;
    nx_stream_policy stream;
} nx_snell_plan;
typedef const char *(*nx_snell_prepare)(const nx_snell_options *, nx_snell_plan *);

/* Check the v1 result prefix against the supplied options. The caller also
   checks direction: only listeners without an explicit capacity use defaults.
   The module chooses the default and the bounded ping cache size. */
static inline int nx_snell_plan_valid(const nx_snell_options *o, const nx_snell_plan *p) {
    if (!o || o->version != NX_SNELL_PLAN_ABI ||
        o->size < offsetof(nx_snell_options, reuse) + sizeof(o->reuse) ||
        !p || p->version != NX_SNELL_PLAN_ABI ||
        p->size < offsetof(nx_snell_plan, stream) + sizeof(p->stream) ||
        p->framing != o->framing || p->obfs != o->obfs ||
        o->reuse > 1 || o->fast_open > 1 ||
        !!p->stream.idle_limit != o->reuse || !!p->stream.idle_ms != o->reuse ||
        o->has_capacity > 1 || (o->has_capacity && p->replay_capacity != o->capacity))
        return 0;
    if (o->wire_version == 6) {
        if (p->framing < NX_SNELL_SHAPED || p->framing > NX_SNELL_RAW || p->obfs != NX_SNELL_OBFS_NONE)
            return 0;
    } else if ((o->wire_version != 4 && o->wire_version != 5) ||
               p->framing != NX_SNELL_LEGACY || p->obfs > NX_SNELL_OBFS_TLS)
        return 0;
    if (!p->replay_capacity) return !p->ping_capacity;
    return p->replay_capacity <= UINT32_MAX / 2 &&
           p->ping_capacity >= 16 && p->ping_capacity <= p->replay_capacity;
}

/* The decoded spans borrow the authenticated plaintext. No input is retained.
   Writers require non-overlapping storage. Failure leaves outputs unchanged.
   Only the request reader can return MORE, for a header split across records. */
#define NX_SNELL_WIRE_ABI 1u
#define NX_SNELL_MORE 1
#define NX_SNELL_INVALID (-5)
typedef struct nx_snell_request {
    const uint8_t *client_id, *host;
    size_t client_size, host_size;
    uint16_t port;
    uint8_t command;
} nx_snell_request;

typedef struct nx_snell_packet {
    const uint8_t *address, *payload;
    size_t address_size, payload_size;
    uint16_t port;
    uint8_t family; /* 0 domain (request only), 4 IPv4, 6 IPv6 */
} nx_snell_packet;

typedef struct nx_snell_wire_v1 {
    uint32_t version, size;
    int (*read_request)(const uint8_t *, size_t, nx_snell_request *, size_t *consumed);
    int (*write_request)(const nx_snell_request *, uint8_t *, size_t capacity, size_t *written);
    /* One packet per plaintext record. request is 1 for client to server,
       0 for server to client. Capacity includes all packet headers. */
    int (*read_packet)(const uint8_t *, size_t, int request, nx_snell_packet *);
    int (*write_packet)(const nx_snell_packet *, int request, uint8_t *, size_t capacity, size_t *written);
    /* A complete authenticated tunnel reply. Success starts with 0 and
       may carry early data. Rejection starts with 2, code and message size.
       The returned body borrows the record. */
    int (*read_reply)(const uint8_t *, size_t, uint8_t *kind, uint8_t *code,
                      const uint8_t **body, size_t *length);
    int (*write_reply)(uint8_t kind, uint8_t code, const uint8_t *body, size_t length,
                       uint8_t *out, size_t capacity, size_t *written);
} nx_snell_wire_v1;

typedef struct nx_filter_v1 {
    uint32_t version, size;
    const char *name;
    const nx_snell_filter *snell;
    const nx_shadowtls_filter *shadowtls;
    nx_snell_prepare prepare_snell;
    const nx_snell_wire_v1 *snell_wire;
} nx_filter_v1;

static inline int nx_filter_valid(const nx_filter_v1 *api) {
    if (!api || api->version != NX_FILTER_ABI || api->size < offsetof(nx_filter_v1, shadowtls) + sizeof(api->shadowtls) || !api->name)
        return 0;
    if (api->snell)
        return !api->shadowtls && api->snell->write && api->snell->read &&
               api->snell->finish && api->snell->resume;
    return api->shadowtls && api->shadowtls->write && api->shadowtls->read;
}
static inline nx_snell_prepare nx_snell_planner(const nx_filter_v1 *api) {
    return nx_filter_valid(api) && api->snell &&
           api->size >= offsetof(nx_filter_v1, prepare_snell) + sizeof(api->prepare_snell)
        ? api->prepare_snell : NULL;
}
static inline const nx_snell_wire_v1 *nx_snell_wire(const nx_filter_v1 *api) {
    if (!nx_filter_valid(api) || !api->snell ||
        api->size < offsetof(nx_filter_v1, snell_wire) + sizeof(api->snell_wire)) return NULL;
    const nx_snell_wire_v1 *w = api->snell_wire;
    return w && w->version == NX_SNELL_WIRE_ABI &&
           w->size >= offsetof(nx_snell_wire_v1, write_reply) + sizeof(w->write_reply) &&
           w->read_request && w->write_request && w->read_packet && w->write_packet &&
           w->read_reply && w->write_reply ? w : NULL;
}
#ifdef __cplusplus
}
#endif
#endif
