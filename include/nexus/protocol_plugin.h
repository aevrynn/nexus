#ifndef NEXUS_PROTOCOL_PLUGIN_H
#define NEXUS_PROTOCOL_PLUGIN_H
#include <stddef.h>
#include <stdint.h>
#include "protocol_buffer.h"
#include "protocol_datagram.h"
#include "protocol_mux.h"
#include "protocol_filter.h"
#include "protocol_runtime.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_PROTOCOL_ABI 3u
#define NX_HOST_ABI 1u
#define NX_INBOUND 1u
#define NX_OUTBOUND 2u
#define NX_DATAGRAMS 4u
#define NX_SOCKS_ADDRESS 8u
#define NX_TRAILING_CRLF 16u
#define NX_ENDPOINT 32u
#define NX_DECODE_IN_PLACE 64u
#define NX_READY 0
#define NX_READ 1
#define NX_WRITE 2
#define NX_MORE 3
#define NX_WAIT 4
#define NX_READ_PREFIX 6
/* End an inbound handshake locally after emitting any response via NX_WRITE.
   Only allowed with NX_LOCAL_SERVICE. No outbound or route is created. */
#define NX_FINISH 5
#define NX_LOCAL_SERVICE 256u
#define NX_SERVICE 512u
#define NX_KDL_OPTIONS 128u
#define NX_HOST_STREAM 1024u
#define NX_HOST_AUTH 2048u
#define NX_HOST_TLS 4096u
#define NX_HOST_QUIC 8192u
#define NX_HOST_QUIC_SERVER 16384u
#define NX_TCP 1u
#define NX_UDP 2u

/* TCP host is a domain or binary IP. Family is 0, 4 or 6. Port is host order.
   UDP is a stream association, carrying Nexus UoT frames in both directions. */
typedef struct nx_destination {
    uint8_t network, family, length, host[255];
    uint16_t port;
} nx_destination;

typedef struct nx_io {
    const uint8_t *input;
    size_t available, consumed;
    uint8_t *output;
    size_t capacity, produced;
} nx_io;

/* Userspace IP endpoint. Both address arrays are in network order. A ready
   snapshot has at least one family and a nonzero, strictly increasing revision.
   Keep the same revision while the network is unchanged. Before publishing a
   replacement (including after a withdrawal), discard stale packets. */
typedef struct nx_endpoint_network {
    uint64_t revision;
    uint8_t has_ipv4, has_ipv6, ipv4[4], ipv6[16];
} nx_endpoint_network;

/* Optional, read-only endpoint metrics. Host initializes version and size.
   Write only fields that fit and set their flags. Never include credentials.
   Called on the control thread, concurrently with workers. Do not perform I/O,
   change state or retain the output. The revision is zero when disconnected. */
#define NX_STATUS_ABI 1u
#define NX_STATUS_LATENCY 1u
#define NX_STATUS_PEERS 2u
#define NX_STATUS_NEEDS_LOGIN 4u
#define NX_STATUS_PENDING 8u

/* Optional per-instance endpoint control. Each action is one bit. The host
   serializes commands on the control thread. Callbacks must only enqueue work
   or change local state, never wait for network I/O. Check revision again
   before accepting work. Cancel pending work before releasing configuration. */
#define NX_ENDPOINT_RECONNECT 1u
#define NX_ENDPOINT_LOGIN 2u
#define NX_ENDPOINT_LOGOUT 4u
#define NX_ENDPOINT_CANCEL 8u
#define NX_ENDPOINT_SELECT_EXIT 16u
#define NX_ENDPOINT_PING 32u
#define NX_ENDPOINT_CLOSE_IDLE 64u
#define NX_ACTION_ACCEPTED 0
#define NX_ACTION_BUSY 1
#define NX_ACTION_STALE 2
#define NX_ACTION_UNAVAILABLE 3
typedef struct nx_endpoint_status {
    uint32_t version, size, flags;
    uint32_t latency_ms, peers;
} nx_endpoint_status;

/* Borrowed stable exit IDs. emit returns 0 on success. Stop on any
   nonzero result. Never retain emit or its context. */
typedef int (*nx_exit_emit)(void *context, const char *id, size_t length, int selected);
typedef void (*nx_endpoint_wake)(void *context);
#define NX_ENDPOINT_ABI 2u
typedef struct nx_endpoint_v2 {
    uint32_t version, size;
    /* 1 ready, 0 temporarily unavailable, negative on permanent failure. */
    int (*network)(void *configuration, nx_endpoint_network *out);
    int (*failed)(void *configuration); /* 0 healthy, nonzero on permanent failure */
    /* Host-assigned worker IDs are unique within this configuration. Return 0
       on success. A failed bind retains neither wake nor context. On success
       notify the worker asynchronously when packets arrive or status changes.
       Notify every registered worker on address/revision changes or failure.
       Unbind revokes the callback and context before returning. No callback
       may remain in flight afterwards. All workers unbind before release. */
    int (*bind_worker)(void *configuration, uint32_t worker_id, uint16_t mtu,
                       nx_endpoint_wake wake, void *context);
    void (*unbind_worker)(void *configuration, uint32_t worker_id);
    /* Send one complete IPv4/IPv6 packet. Return 1 on success, 0 on
       backpressure or stale revision, negative on permanent failure. */
    int (*send)(void *configuration, uint32_t worker_id, uint64_t revision,
                const uint8_t *packet, size_t length);
    /* Drain up to capacity packets for this worker without waiting. Return
       the count, 0 on empty/stale revision, negative on permanent failure.
       Slot i begins at data + i * mtu. Set lengths[i] to 1..mtu. A short
       batch means the queue is drained; wake the worker on new arrivals. */
    int (*receive_batch)(void *configuration, uint32_t worker_id, uint64_t revision,
                         uint8_t *data, uint16_t mtu, uint16_t *lengths, size_t capacity);
    /* 1 snapshot for this revision, 0 unavailable or stale, negative on
       reporting error. Reporting failures do not terminate the data plane. */
    int (*status)(void *configuration, uint64_t revision, nx_endpoint_status *out);
    /* Both fields are optional as a pair. Only advertise supported actions.
       Login starts the plugin's own authentication flow. No credentials are
       transported here. Return NX_ACTION_* or a negative error on failure. */
    uint32_t actions;
    int (*command)(void *configuration, uint32_t action, uint64_t revision);
    /* Called once after workers detach and before release. Signal cancellation
       without waiting. Also valid for a configured but never started instance. */
    void (*stop)(void *configuration);
    /* Derive a distinct configuration sharing this identity. No I/O during
       construction. The host stops and releases each view before its parent. */
    void *(*derive_exit)(void *configuration, const char *id, size_t length);
    /* Nonblocking local snapshot. 1 complete, 0 stale, negative error. */
    int (*exits)(void *configuration, uint64_t revision, nx_exit_emit emit, void *context);
    /* SELECT_EXIT or PING. Validate the borrowed target and revision before
       enqueueing. Use CANCEL to abort and status to report latency. */
    int (*target_command)(void *configuration, uint32_t action, uint64_t revision,
                          const char *target, size_t length);
} nx_endpoint_v2;

#define NX_CRYPTO_ABI 1u
#define NX_AES_128_GCM 1u
#define NX_AES_256_GCM 2u
#define NX_CHACHA20_POLY1305 3u
#define NX_XCHACHA20_POLY1305 4u
#define NX_AEAD_TAG_BYTES 16u

typedef struct nx_aead nx_aead;
typedef struct nx_crypto_v1 {
    uint32_t version, size;
    /* The host owns this reusable key context. The caller must destroy it
       before release returns. Never reuse a nonce under the same key. */
    nx_aead *(*create)(uint32_t algorithm, const uint8_t *key, size_t key_size);
    void (*destroy)(nx_aead *key);
    /* In-place operations on borrowed storage. Seal needs 16 bytes of
       tailroom. Open verifies and removes the tag. Nonce and AAD must be
       disjoint from the output. On failure discard the whole block. */
    int (*seal)(const nx_aead *key, nx_buffer *block, const uint8_t *nonce, size_t nonce_size,
                const uint8_t *aad, size_t aad_size);
    int (*open)(const nx_aead *key, nx_buffer *block, const uint8_t *nonce, size_t nonce_size,
                const uint8_t *aad, size_t aad_size);
    /* RFC 5869. Output (1..8160 bytes) must not overlap any input.
       All operations return 0 on success and -1 on failure. */
    int (*hkdf_sha256)(uint8_t *out, size_t length, const uint8_t *secret, size_t secret_size,
                       const uint8_t *salt, size_t salt_size, const uint8_t *info, size_t info_size);
    void (*cleanse)(uint8_t *data, size_t length);
} nx_crypto_v1;

/* Small inline validator shared by C and C++ plugins. It only inspects the
   advertised table and never calls into the host. */
static inline int nx_crypto_v1_has_keys(const nx_crypto_v1 *api) {
    return api && api->version == NX_CRYPTO_ABI &&
           api->size >= offsetof(nx_crypto_v1, destroy) + sizeof(api->destroy) &&
           api->create && api->destroy;
}

static inline int nx_crypto_v1_valid(const nx_crypto_v1 *api) {
    return nx_crypto_v1_has_keys(api) &&
           api->size >= offsetof(nx_crypto_v1, cleanse) + sizeof(api->cleanse) &&
           api->seal && api->open && api->hkdf_sha256 && api->cleanse;
}

#define NX_AUTH_ABI 1u
/* Immutable, borrowed through release(). Verify a presented password.
   Never store the candidate or return the configured password. */
typedef struct nx_auth_v1 {
    uint32_t version, size;
    const void *context;
    int (*verify)(const void *context, const uint8_t *candidate, size_t length);
} nx_auth_v1;

/* Shared immutable host services. Safe on any worker until release returns.
   Check version and size before use. New services append to this table. */
typedef struct nx_host_v1 {
    uint32_t version, size;
    /* Milliseconds since an unspecified epoch, for elapsed time only. */
    uint64_t (*monotonic_ms)(void);
    /* 0 on success, negative on failure. Discard all output on failure.
       The caller owns the buffer. NULL is valid only for zero length. */
    int (*secure_random)(uint8_t *out, size_t length);
    const nx_crypto_v1 *crypto;
    const nx_runtime_v1 *runtime;
    /* Optional tail. NULL without host-password-file. */
    const nx_auth_v1 *auth;
    /* Check size and NX_RECORD_ABI during configure before using records. */
    uint32_t record_abi;
} nx_host_v1;

#define NX_SERVICE_ABI 1u
#define NX_LOG_INFO 1u
#define NX_LOG_WARN 2u
#define NX_LOG_ERROR 3u

/* Service callbacks run on the management executor. Never block or keep a
   borrowed argument. Emit numeric diagnostics only, never credential data.
   The context and emit function are valid until stop returns. */
typedef void (*nx_service_emit)(void *context, uint32_t level, uint32_t event, uint64_t value);
typedef struct nx_service_v1 {
    uint32_t version, size;
    int (*start)(void *configuration, void *context, nx_service_emit emit);
    void (*poll)(void *configuration, uint64_t monotonic_ms);
    void (*stop)(void *configuration);
} nx_service_v1;

#define NX_REQUEST_ABI 1u
#define NX_REQUEST_CODEC 32768u
#define NX_REQUEST_BAD_KEY -1
#define NX_REQUEST_BAD_COMMAND -2
#define NX_REQUEST_BAD_ADDRESS -3
#define NX_REQUEST_BAD_FRAME -4
#define NX_REQUEST_NO_SPACE -5
/* Stateless request header codecs. The host owns transport, user lookup
   and all storage. A codec-only descriptor does not require session hooks.
   derive runs at configuration time. sha224 writes 28 bytes on success. */
typedef int (*nx_sha224)(const uint8_t *, size_t, uint8_t *);
typedef struct nx_request_v1 {
    uint32_t version, size;
    const char *name;
    uint32_t key_bytes, max_header;
    int (*derive)(nx_sha224 sha224, const uint8_t *password, size_t length, uint8_t *key);
    /* Return NX_READY and set used, or a negative NX_REQUEST_* error.
       key and output have key_bytes and capacity bytes respectively. */
    int (*write)(const uint8_t *key, const nx_destination *destination,
                 uint8_t *output, size_t capacity, size_t *used);
    /* Input always starts at the beginning of the header. NX_READ needs
       another chunk. NX_READY returns a borrowed key within the consumed
       prefix, and leaves any application payload with the host. */
    int (*read)(const uint8_t *input, size_t length, nx_destination *destination,
                const uint8_t **key, size_t *used);
} nx_request_v1;

/* Connected request transports run only during the initial exchange. The
   host owns one zero-initialized exchange per attempt, stable until destroy.
   Pass nx_request_open_v1 as the configuration to transport.open. The key
   is outbound only and borrowed until destroy. The plugin may return the
   exchange itself as state, or allocate its own state and release it in
   destroy. No pointer to the destination or I/O buffer may be retained.
   Inbound NX_READY reports the authenticated-key candidate and header by
   offsets into the unmodified prefix. The host authenticates before routing.
   count must be zero on NX_READY. Payload starts at consumed. */
#define NX_REQUEST_TRANSPORT 524288u
#define NX_REQUEST_OPEN_ABI 1u
typedef struct nx_request_exchange {
    const uint8_t *key;
    size_t key_size, key_offset, consumed;
    uint32_t phase;
} nx_request_exchange;

typedef struct nx_request_open_v1 {
    uint32_t version, size;
    nx_request_exchange *exchange;
} nx_request_open_v1;

/* Authenticated session framing. Host adapters own keys, identity selection,
   replay admission and packet numbers. Codecs see only authenticated plaintext
   on read. Synchronous, allocation-free, borrowed buffers, no retained state.
   Offsets in nx_session_fields are relative to the supplied plaintext body.
   For stream requests address starts at zero. For native datagrams payload
   follows address immediately. Never include payload in write_packet. */
#define NX_SESSION_CODEC 65536u
#define NX_SESSION_ABI 1u
#define NX_SESSION_LENGTH -1
#define NX_SESSION_TYPE -2
#define NX_SESSION_TIME -3
#define NX_SESSION_BINDING -4
#define NX_SESSION_ADDRESS -5
#define NX_SESSION_PADDING -6
#define NX_SESSION_COLLISION -7
typedef struct nx_session_fields {
    uint64_t timestamp, packet_id;
    size_t address_offset, address_size, payload_offset;
} nx_session_fields;
/* One direction per channel. The host owns the key context and the state
   storage. Move state only by transferring exclusive ownership. Never reuse
   a channel after an error. All callbacks are synchronous. */
#define NX_CHANNEL_ABI 1u
#define NX_SESSION_AUTH -8
#define NX_SESSION_CLOSED -9
#define NX_SESSION_BACKEND -10
#define NX_SESSION_REPLAY -11
typedef int (*nx_channel_apply)(void *key, const uint8_t nonce[12], const uint8_t *input,
                                size_t length, uint8_t *output, size_t exact_size);
typedef struct nx_channel_state {
    uint32_t version, size;
    void *key;
    nx_channel_apply apply;
    uint8_t nonce[12], sealing, active;
} nx_channel_state;

/* The identity callback receives only indexes into an immutable host chain.
   For native UDP, mask is the 16-byte separate header. For TCP it is NULL.
   The host performs a whole identity transform without exporting raw keys. */
typedef int (*nx_identity_transform)(void *context, size_t index, const uint8_t *mask, uint8_t out[16]);
/* Admission is scoped to the selected user. Call only after authentication
   and timestamp validation, once per request. The host owns the replay table. */
typedef int (*nx_replay_admit)(void *context, uint64_t timestamp);

typedef struct nx_channel_v1 {
    uint32_t version, size;
    int (*start)(nx_channel_state *state, void *key, nx_channel_apply apply, int sealing);
    int (*chunk)(nx_channel_state *state, const uint8_t *input, size_t length,
                 uint8_t *output, size_t capacity);
    /* One complete length-prefixed frame, 34 bytes of expansion. */
    int (*frame)(nx_channel_state *state, const uint8_t *input, size_t length,
                 uint8_t *output, size_t capacity);
    /* Authenticated fixed prefix. Request reads require a replay callback.
       A reply carries the original salt, checked by the host before use. */
    int (*accept)(nx_channel_state *state, const uint8_t *input, size_t length,
                  int response, uint64_t now, size_t binding_size, uint8_t *binding,
                  uint16_t *next_length, nx_replay_admit admit, void *context);
    int (*identities)(size_t count, const uint8_t *mask, uint8_t *output, size_t capacity,
                      nx_identity_transform transform, void *context);
    const nx_record_v1 *records;
    /* Seal fixed and variable blocks into an exact-sized output, excluding
       salt and identity chain. No binding for requests, no address or padding
       for responses. apply must support exact in-place seal. */
    int (*begin)(nx_channel_state *state, uint8_t *output, size_t size, uint64_t time,
                 const uint8_t *binding, size_t binding_size, const uint8_t *address,
                 size_t address_size, const uint8_t *padding, size_t padding_size,
                 const uint8_t *payload, size_t payload_size);
} nx_channel_v1;

static inline int nx_channel_valid(const nx_channel_v1 *api) {
    return api && api->version == NX_CHANNEL_ABI &&
           api->size >= offsetof(nx_channel_v1, begin) + sizeof(api->begin) &&
           api->begin && api->start && api->chunk && api->frame && api->accept && api->identities &&
           nx_record_valid(api->records);
}

typedef struct nx_session_v1 {
    uint32_t version, size;
    const char *name;
    /* Request binding is empty. Response binding is the original request
       salt. The host compares the echoed bytes at binding_offset before use. */
    int (*write_fixed)(uint8_t *out, size_t capacity, int response, uint64_t time,
                       uint16_t length, const uint8_t *binding, size_t binding_size);
    int (*read_fixed)(const uint8_t *in, size_t size, int response, uint64_t now,
                      size_t binding_size, uint64_t *time, uint16_t *length, size_t *binding_offset);
    int (*write_request)(uint8_t *out, size_t size, const uint8_t *address, size_t address_size,
                         const uint8_t *padding, size_t padding_size, const uint8_t *payload, size_t payload_size);
    int (*read_request)(const uint8_t *in, size_t size, nx_session_fields *fields);
    /* 16-byte separate header, 8-byte session IDs. A non-null client ID
       denotes a server reply. The body prefix excludes the borrowed payload. */
    int (*write_packet)(uint8_t *header, uint8_t *prefix, size_t capacity,
                        const uint8_t *session, uint64_t id, uint64_t time, const uint8_t *client,
                        const uint8_t *address, size_t address_size, const uint8_t *padding, size_t padding_size);
    int (*read_packet)(const uint8_t *header, const uint8_t *body, size_t size, uint64_t now,
                       const uint8_t *client, nx_session_fields *fields);
    const nx_channel_v1 *channel; /* optional tail */
} nx_session_v1;

static inline int nx_session_valid(const nx_session_v1 *api) {
    return api && api->version == NX_SESSION_ABI &&
           api->size >= offsetof(nx_session_v1, read_packet) + sizeof(api->read_packet) &&
           api->name && api->write_fixed && api->read_fixed && api->write_request &&
           api->read_request && api->write_packet && api->read_packet;
}

/* Module-owned configuration resources. A batch is thread-local and must
   unwind in reverse creation order on the creating thread. A listener group
   may span workers and reloads. The host shares its ownership and passes only
   borrowed pointers to factories in the originating module. No I/O, no
   exceptions. NULL indicates creation failure. Destroy exactly once. */
#define NX_RESOURCE_ABI 1u
#define NX_RESOURCE_BATCH 1u
#define NX_RESOURCE_LISTENERS 2u
typedef struct nx_resource_v1 {
    uint32_t version, size, scope;
    void *(*create)(void);
    void (*destroy)(void *resource);
} nx_resource_v1;

/* Callbacks may use host services but must never block, throw, retain borrowed
   buffers or re-enter the relay. Configurations can be shared across workers. Each session runs
   on one worker. All allocation and destruction stay in the same library. */
/* A host-driven transport starts on an already connected, possibly layered
   stream. The destination is borrowed for open only and NULL on inbound.
   deadline_ms is absolute on host.monotonic_ms, UINT64_MAX if unbounded.
   The existing handshake, principal, result and codec callbacks receive the
   returned state. On NX_READY count may expose decrypted early bytes in
   buffer[0..count). The host delivers these once before the next wire read.
   A successful open has exactly one destroy after all stream I/O drains.
   interrupt is optional. A failed or cancelled handshake calls it once
   before destroy. It must never free the state. */
#define NX_TRANSPORT_ABI 1u
typedef struct nx_transport_v1 {
    uint32_t version, size;
    void *(*open)(const void *configuration, uint32_t role,
                  const nx_destination *destination, uint64_t deadline_ms);
    void (*destroy)(void *state);
    void (*interrupt)(void *state);
    /* Alternative inbound local service. Requires NX_LOCAL_SERVICE and
       lifecycle. The host transfers the already accepted TCP handle and
       quota to the worker scope. Use runtime.tcp and close it when done.
       Return NX_READY to retain the handle, otherwise the host closes it.
       No stream codecs, principal limits or forwarding in this mode. */
    int (*accept_local)(void *configuration, nx_task_scope *scope,
                        uint64_t generation, uint64_t stream);
} nx_transport_v1;

static inline int nx_transport_valid(const nx_transport_v1 *t, uint32_t role) {
    if (!t || t->version != NX_TRANSPORT_ABI ||
        t->size < offsetof(nx_transport_v1, accept_local) + sizeof(t->accept_local) ||
        (role != NX_INBOUND && role != NX_OUTBOUND)) return 0;
    if (role == NX_INBOUND && t->accept_local) return 1;
    return t->open && t->destroy;
}

typedef struct nx_protocol_v3 {
    uint32_t version, size, capabilities;
    /* NX_KDL_OPTIONS accepts a KDL document as options. Its contents are
       borrowed during configure. Configuration format is per descriptor. */
    void *(*configure)(const nx_host_v1 *host, uint32_t role, const char *options, size_t length);
    void (*release)(void *configuration);
    void *(*open)(const void *configuration);
    void (*close)(void *session);
    /* Start with empty input. NX_READ requests exactly *count bytes, NX_WRITE
       sends *count bytes. NX_READ_PREFIX preserves buffer[0..received) and
       appends one nonempty read up to *count TOTAL bytes. The next callback
       receives the accumulated size. Require received < *count <= capacity.
       NX_READ starts over. NX_WRITE and NX_WAIT reset received to zero.
       NX_READY completes the handshake. A negative return
       rejects it. The inbound fills destination, the outbound receives it.
       NX_WAIT requests *count milliseconds on the host event loop. It does
       not extend the handshake deadline. Resume with received=0 unless the
       operation was cancelled or timed out. Never retain the buffer. */
    int (*handshake)(void *session, nx_destination *destination, uint8_t *buffer,
                     size_t capacity, size_t received, size_t *count);
    /* Optional codecs. NX_READY consumes all input, NX_MORE requests another
       call with the remainder. final marks EOF and may flush pending output.
       A null callback passes bytes through without an intermediate copy. */
    int (*encode)(void *session, nx_io *io, int final);
    /* NX_DECODE_IN_PLACE opts into aliasing input and output. In that
       mode consume the entire chunk and return NX_READY, producing at most
       available bytes. EOF carries no data and cannot flush extra output. */
    int (*decode)(void *session, nx_io *io, int final);
    /* Optional inbound identity, borrowed until the next callback. */
    const char *(*principal)(void *session, size_t *length);
    /* Optional raw response sent after the host resolves an inbound request. */
    int (*result)(void *session, int connected, uint8_t *out, size_t capacity, size_t *written);
    /* Required with NX_ENDPOINT. configure receives NX_ENDPOINT as its role.
       Endpoint-only plugins may omit the stream callbacks. */
    const nx_endpoint_v2 *endpoint;
    /* Optional maximum scratch space for handshake and result callbacks.
       Zero selects 65536. A smaller value reduces per-connection allocation.
       Append fields only, and read them only if size includes the field. */
    uint32_t handshake_capacity;
    uint32_t result_capacity;
    /* Optional extensions. Omit a table by setting its pointer to NULL. */
    const nx_stream_v1 *stream;
    const nx_datagram_v1 *datagram;
    /* Optional library-level selector. Name is borrowed, length-delimited
       UTF-8. Return a stable descriptor or NULL. No recursive selection. */
    const struct nx_protocol_v3 *(*select_protocol)(const char *name, size_t length);
    /* Optional worker-scoped host tasks. */
    const nx_lifecycle_v1 *lifecycle;
    /* NX_SERVICE only. start is never called during configuration checks.
       On start failure undo partial setup before returning a negative code. */
    const nx_service_v1 *service;
    const nx_request_v1 *request; /* NX_REQUEST_CODEC, optional tail */
    /* Optional stream receive path, mutually exclusive with decode.
       Fail configure on hosts without record_abi to avoid raw passthrough. */
    const nx_record_v1 *records;
    const nx_session_v1 *session_codec; /* NX_SESSION_CODEC */
    const nx_mux_v1 *mux;
    const nx_filter_v1 *filter;
    const nx_resource_v1 *resource; /* optional configuration scope */
    const nx_transport_v1 *transport; /* optional connected stream factory */
} nx_protocol_v3;

typedef const nx_protocol_v3 *(*nx_protocol_entry)(void);

static inline int nx_request_transport_valid(const nx_protocol_v3 *api, uint32_t role) {
    const uint32_t required = NX_REQUEST_CODEC | NX_REQUEST_TRANSPORT | role;
    if (!api || api->version != NX_PROTOCOL_ABI ||
        api->size < offsetof(nx_protocol_v3, transport) + sizeof(api->transport) ||
        (api->capabilities & required) != required || !api->handshake ||
        !nx_transport_valid(api->transport, role) || api->transport->accept_local) return 0;
    const nx_request_v1 *r = api->request;
    return r && r->version == NX_REQUEST_ABI && r->size >= sizeof(*r) && r->name &&
           r->key_bytes && r->key_bytes <= r->max_header && r->derive && r->read && r->write;
}

/* Safely test an optional tail field before reading it. The subtraction form
   avoids wraparound when a malformed descriptor advertises a tiny table. */
static inline int nx_protocol_v3_has(const nx_protocol_v3 *api, size_t offset, size_t bytes) {
    return api && offset <= api->size && bytes <= api->size - offset;
}

static inline const nx_resource_v1 *nx_protocol_resource(const nx_protocol_v3 *api, uint32_t scope) {
    if (!api || api->version != NX_PROTOCOL_ABI ||
        !nx_protocol_v3_has(api, offsetof(nx_protocol_v3, resource), sizeof(api->resource))) return NULL;
    const nx_resource_v1 *r = api->resource;
    if (!r || r->version != NX_RESOURCE_ABI ||
        r->size < offsetof(nx_resource_v1, destroy) + sizeof(r->destroy) ||
        (scope != NX_RESOURCE_BATCH && scope != NX_RESOURCE_LISTENERS) ||
        r->scope != scope || !r->create || !r->destroy) return NULL;
    return r;
}

#ifdef _WIN32
#define NX_PROTOCOL_EXPORT __declspec(dllexport)
#else
#define NX_PROTOCOL_EXPORT __attribute__((visibility("default")))
#endif
const nx_protocol_v3 *nexus_protocol(void);
#ifdef __cplusplus
}
#endif
#endif
