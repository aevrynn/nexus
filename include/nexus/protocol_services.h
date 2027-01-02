#ifndef NEXUS_PROTOCOL_SERVICES_H
#define NEXUS_PROTOCOL_SERVICES_H
#include "protocol_http.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_SERVICE_LISTENER_ABI 2u
#define NX_SERVICE_ACTIVE_ABI 1u
#define NX_SERVICE_CHANNEL_ABI 1u
#define NX_SERVICE_WEBSOCKET 1u
#define NX_SERVICE_TEXT_FRAMES 2u
#define NX_SERVICE_PEER_DIRECTORY 4u

/* Passive service. The host binds one stream listener and optionally a
   datagram socket. Addresses are numeric and ports are in host order.
   A zero port selects an ephemeral port. Zero limits mean unlimited.
   For an HTTP upgrade the host negotiates the indicated token or WebSocket,
   including masking and control frames. An empty upgrade token selects an
   ordinary byte stream. All text in the plan lives until stop(). */
typedef struct nx_service_plan {
    nx_socket_address stream, datagram;
    nx_option_text certificate, private_key, state_file;
    nx_option_text upgrade, subprotocol;
    size_t max_pending, max_streams, queue_limit;
    const nx_option_text *urls; /* ordered HTTP destinations */
    size_t url_count;
    uint32_t flags, handshake_ms, timer_ms;
    uint16_t datagram_bytes; /* max received and reply bytes, zero without UDP */
    const nx_option_text *peer_endpoints; /* declared lookup tags, kept active while attached */
    size_t peer_endpoint_count;
} nx_service_plan;

typedef struct nx_service_identity {
    nx_option_text initial_state; /* persist only when state_file was absent */
    const uint8_t *public_key;
    size_t key_size;
} nx_service_identity;

/* Request each name once. A missing field has present == 0. NX_OPTION_INT
   and NX_OPTION_BOOL use number, NX_OPTION_UINT uses unsigned_number.
   NX_OPTION_STRING appends the decoded bytes to the supplied text buffer.
   Keep writable storage separate from the document and field descriptors. */
typedef struct nx_service_scalar {
    nx_option_text name;
    uint32_t kind;
    int present;
    union {
        int64_t number;
        uint64_t unsigned_number;
    };
    nx_buffer text;
} nx_service_scalar;

/* A synchronous write lends both segments until return. The host queues
   one message or returns zero on backpressure, stale id or half-close.
   close_after always closes admission and drains already queued writes.
   No operation invokes the application recursively. The channel is valid
   from attach through the last close. Its operations run on its owner. */
typedef struct nx_service_channel_v1 {
    uint32_t version, size;
    void *context;
    int (*send)(void *context, uint64_t id, const uint8_t *prefix, size_t prefix_size,
                const uint8_t *body, size_t body_size, int close_after);
    /* Available only when NX_SERVICE_PEER_DIRECTORY was requested.
       Return 1 for a current peer and 0 for an undeclared or missing tag or key. */
    int (*known_peer)(void *context, nx_option_text endpoint, const uint8_t *key, size_t size);
    /* Parse one complete JSON object. Reject duplicate requested members
       and validate but ignore unrelated values. Strings have no trailing
       NUL. Returns zero on success. Discard all results on failure. */
    int (*json)(nx_option_text document, nx_service_scalar *fields, size_t count);
} nx_service_channel_v1;

/* NX_WAIT asks for one HTTP(S) POST. The host borrows the request until
   the response or cancellation. The owner must keep its backing storage
   valid until step resumes or close runs. No reads on this session while
   paused. A failed exchange resumes with response.status = 0. */
typedef struct nx_service_request {
    size_t destination; /* index into the configured plan */
    nx_option_text content_type, body;
    uint32_t timeout_ms;
    size_t max_response;
} nx_service_request;

typedef struct nx_service_metrics {
    size_t active_peers;
    uint64_t messages_forwarded, messages_dropped, probes_replied;
} nx_service_metrics;

typedef struct nx_service_listener_v2 {
    uint32_t version, size;
    /* Replaces configure for this role. No I/O or traffic during prepare.
       The service root owns start, stop and release as usual. */
    void *(*prepare)(const nx_host_v1 *, const nx_options_v1 *);
    /* Idempotent, after prepare. May run before start for validation.
       It cannot depend on an open listener or on persistent state. */
    int (*plan)(const void *configuration, nx_service_plan *);
    /* Called once after start and before exposure. Existing private state
       is borrowed for this call only. A null pointer means no file.
       identity is borrowed until attached, called once on success or
       failure so sensitive output can be erased before accepting traffic. */
    int (*attach)(void *configuration, const nx_service_channel_v1 *,
                  nx_option_text state, nx_service_identity *identity);
    void (*attached)(void *configuration);
    /* Optional HTTP route. 101 negotiates the requested upgrade. Other
       supported status codes send a terminal empty HTTP response. */
    int (*route)(const void *configuration, const nx_http_message *request);
    void *(*open)(void *configuration, uint64_t id);
    /* Process any complete frames in the input. Return NX_READY after
       consuming the whole block, NX_WAIT with *consumed set to the exact
       prefix, or negative to close. Responses are borrowed for one call,
       delivered with no input. All work is serialized on the listener
       executor. close runs after I/O drains, exactly once per open. */
    int (*step)(void *session, const uint8_t *input, size_t length, size_t *consumed,
                const nx_http_message *response, nx_service_request *request);
    void (*close)(void *session);
    void (*timer)(void *configuration, uint64_t monotonic_ms);
    /* A positive return sends one reply to the source. Zero drops it.
       Input may alias reply storage. The host discards invalid replies. */
    int (*datagram)(void *configuration, const nx_socket_address *source,
                    const uint8_t *input, size_t length, nx_buffer *reply);
    /* Optional snapshot, read on the same executor between events. */
    void (*snapshot)(const void *configuration, nx_service_metrics *out);
} nx_service_listener_v2;

NX_SDK_INLINE int nx_service_listener_valid(const nx_service_listener_v2 *api) {
    return api && api->version == NX_SERVICE_LISTENER_ABI &&
        api->size >= offsetof(nx_service_listener_v2, datagram) + sizeof(api->datagram) &&
        api->prepare && api->plan && api->attach && api->attached &&
        api->open && api->step && api->close;
}

/* A single scope on the service executor. Requires the descriptor lifecycle.
   bind runs after service start, can acquire TCP listeners and check the
   clock-source grant. It returns
   NX_READY to stage those listeners or a negative status to roll them all back.
   Lifecycle start runs when the host publishes admission. All task operations
   use the existing runtime tables. The scope provides direct dialing,
   timers and buffers. Request NX_SERVICE_NEEDS_LOCAL_DNS to enable
   bootstrap resolution on the local resolver. The scope has no forwarding route.
   Network change keeps listener IDs, discards other handles and completes old
   tasks before network_changed allows new work. Lifecycle stop and drained
   also run after a bind failure or an unpublished configuration, before
   service stop. Callbacks always run on the scope's owner. */
typedef struct nx_service_active_v1 {
    uint32_t version, size;
    int (*bind)(void *configuration, nx_task_scope *scope, uint64_t generation);
    uint32_t requirements; /* optional NX_SERVICE_NEEDS_* flags */
} nx_service_active_v1;

#define NX_SERVICE_NEEDS_CLOCK_SOURCE 1u
#define NX_SERVICE_NEEDS_LOCAL_DNS 2u

NX_SDK_INLINE uint32_t nx_service_requirements(const nx_service_active_v1 *api) {
    return api && api->size >= offsetof(nx_service_active_v1, requirements) + sizeof(api->requirements)
        ? api->requirements : 0;
}

NX_SDK_INLINE int nx_service_active_valid(const nx_service_active_v1 *api) {
    return api && api->version == NX_SERVICE_ACTIVE_ABI &&
           api->size >= offsetof(nx_service_active_v1, bind) + sizeof(api->bind) && api->bind &&
           !(nx_service_requirements(api) & ~(NX_SERVICE_NEEDS_CLOCK_SOURCE | NX_SERVICE_NEEDS_LOCAL_DNS));
}

#ifdef __cplusplus
}
#endif
#endif
