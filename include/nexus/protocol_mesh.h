#ifndef NEXUS_PROTOCOL_MESH_H
#define NEXUS_PROTOCOL_MESH_H

#include "protocol_ip.h"
#include "protocol_http.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Mesh endpoints add authenticated channels, identity and name service to
   an IP port. These tables describe transport and management capabilities.
   They contain no wire formats, private protocol state or executor objects. */
#define NX_MESH_EXTENSION "nexus.mesh"
#define NX_MESH_PORT_ABI 1u
#define NX_MESH_HOST_EXTENSION "nexus.mesh.host"
#define NX_MESH_HOST_ABI 1u
#define NX_MESH_HTTP_ABI 1u

/* The host owns the HTTP client. submit copies header fields and borrows
   body bytes until release returns 1 or destroy returns. response exposes
   the first unread segment until consume or another operation. A release
   returning 0 needs more input/output, -1 is fatal. All other int calls
   return 0 on success. A client is confined to its owning executor. */
typedef struct nx_mesh_http nx_mesh_http;
/* Parse a single HTTP/1.x response. Header fields are emitted in order.
   INCOMPLETE is 0, COMPLETE is 1, any error is negative. Do not retain
   response or body views beyond parser destruction. A 101 leaves the
   following bytes untouched. */
typedef struct nx_mesh_reply nx_mesh_reply;
typedef int (*nx_mesh_field)(void *, nx_http_field);
typedef struct nx_mesh_request {
    uint32_t slot, generation;
    int32_t id;
} nx_mesh_request;
typedef struct nx_mesh_http_v1 {
    uint32_t version, size;
    nx_mesh_http *(*create)(size_t budget);
    void (*destroy)(nx_mesh_http *);
    int (*submit)(nx_mesh_http *, const nx_http_message *, nx_mesh_request *);
    int (*response)(nx_mesh_http *, nx_mesh_request, nx_http_message *);
    int (*consume)(nx_mesh_http *, nx_mesh_request, size_t);
    int (*release)(nx_mesh_http *, nx_mesh_request);
    int (*input)(nx_mesh_http *, const uint8_t *, size_t);
    int (*output)(nx_mesh_http *, uint8_t *, size_t capacity, size_t *written);
    nx_mesh_reply *(*reply)(size_t max_body);
    void (*discard)(nx_mesh_reply *);
    int (*parse)(nx_mesh_reply *, const uint8_t *, size_t, int eof, nx_mesh_field, void *,
                 nx_http_message *out, size_t *consumed);
} nx_mesh_http_v1;

/* Assigned by the host from a locked identity record and a trusted secret
   source. All views are borrowed only during identify. The module must
   wipe retained copies before releasing its configuration. */
typedef struct nx_mesh_identity {
    nx_key_view device, node, enrollment;
    nx_option_text platform;
} nx_mesh_identity;

/* Per-worker host extension, valid through destroy. Callbacks use the
   nx_ip_host_v1 context. UDP send/receive are single nonblocking operations
   on a bound host socket. Return 1 for progress, 0 for would-block, -1 on
   failure. Length greater than capacity denotes a truncated datagram.
   reachable returns -1 if the asynchronous underlay probe is pending.
   extra_routes stages optional exclusions and LAN bypasses for the next
   publish, returning 0 after copying them. signal wakes a channel or causes
   it to retire when its generation has changed. It never reenters the port. */
typedef struct nx_mesh_host_v1 {
    uint32_t version, size;
    nx_socket_address local;
    const nx_mesh_http_v1 *http;
    int (*send_udp)(void *, const nx_ip_datagram *);
    int (*receive_udp)(void *, nx_socket_address *, uint8_t *, size_t capacity, size_t *length);
    int (*reachable)(void *, const nx_ip_address *);
    uint64_t (*underlay_revision)(void *);
    int (*extra_routes)(void *, const nx_ip_prefix *optional, size_t optional_count,
                        const nx_ip_prefix *lan, size_t lan_count);
    void (*signal)(void *, size_t slot);
    void (*metadata_changed)(void *);
    /* Disarm the physical UDP read notification during output pressure.
       The plugin supplies a retry deadline until it resumes reads. */
    void (*pause_udp)(void *, int paused);
    /* Present the trusted application's interactive login address to
       the operator. Borrowed for one call, empty after authorization. */
    void (*login)(void *, nx_option_text url);
    /* Optional direct UDP operations. Borrowed through worker destruction.
       Relay traffic stays on its own authenticated channel. */
    const nx_udp_batch_v1 *udp_batch;
} nx_mesh_host_v1;

NX_SDK_INLINE const nx_udp_batch_v1 *nx_mesh_udp_batch(const nx_mesh_host_v1 *host) {
    return host && host->version == NX_MESH_HOST_ABI &&
        host->size >= offsetof(nx_mesh_host_v1, udp_batch) + sizeof(host->udp_batch) &&
        nx_udp_batch_valid(host->udp_batch) ? host->udp_batch : NULL;
}

#define NX_MESH_TLS 1u
#define NX_MESH_PROBE 2u
#define NX_MESH_DISABLE_IPV4 4u
#define NX_MESH_DISABLE_IPV6 8u
/* Resolve and protect an address through the configured bootstrap path.
   CONNECTED carries the result in peer. There is no new socket. */
#define NX_MESH_RESOLVE 16u
#define NX_MESH_STREAM 32u

/* The host copies a changed plan before its next call. profile is the
   zero-based index of a trusted TLS configuration. SIZE_MAX selects a
   dynamic server_name with the default configured trust store. cert_sha256
   is optional, pins a leaf certificate and contains exactly 32 bytes.
   explicit addresses take precedence over bootstrap resolution. */
typedef struct nx_mesh_channel {
    uint64_t generation, deadline_ns;
    uint32_t flags;
    size_t profile;
    nx_option_text host, server_name;
    uint16_t port;
    nx_socket_address first, alternate;
    const uint8_t *cert_sha256;
    size_t output_capacity; /* stream send buffer, at most 1 MiB */
} nx_mesh_channel;
#define NX_MESH_CONNECTED 1u
#define NX_MESH_INPUT 2u
#define NX_MESH_EOF 3u
#define NX_MESH_WRITE 4u
#define NX_MESH_SENT 5u
#define NX_MESH_RELEASED 6u
#define NX_MESH_IDLE 0
#define NX_MESH_TRANSFER 1
#define NX_MESH_CLOSE 2

/* For WRITE the host owns output through completion. TRANSFER commits one
   nonempty send. Exactly one SENT follows a successful write. Any failed
   operation retires the channel. Inputs are borrowed only during the call.
   RELEASED is the final event after cancellation and draining, including
   failed dials. Older generations cannot alter a replacement channel. */
typedef struct nx_mesh_event {
    size_t slot;
    uint64_t generation, now_ns;
    uint32_t kind;
    int status;
    const uint8_t *input;
    size_t length;
    uint8_t *output;
    size_t capacity, written;
    uint64_t deadline_ns;
    nx_socket_address peer;
} nx_mesh_event;

#define NX_MESH_DNS_DEFAULTS 1u
#define NX_MESH_DNS_SEARCH 2u
#define NX_MESH_DNS_LOCAL 1u
#define NX_MESH_DNS_NXDOMAIN 2u
#define NX_MESH_DNS_FORWARD 3u
#define NX_MESH_DNS_NO_DEFAULT 4u
#define NX_MESH_DNS_ADDRESS 1u
#define NX_MESH_DNS_PTR 2u
#define NX_MESH_DNS_UPSTREAM 3u
#define NX_MESH_DNS_SERVER 4u
#define NX_MESH_DNS_SUFFIX 5u
#define NX_MESH_CERT_DOMAIN 6u
#define NX_MESH_DNS_CANONICAL 7u
#define NX_MESH_LOGIN_URL 8u
/* Optional public default URL for display when control-url was omitted.
   Never include credentials. Consumers ignore unknown value kinds. */
#define NX_MESH_DEFAULT_CONTROL_URL 9u

/* Metadata and answer values are borrowed for one callback. For a forward
   plan group indexes consecutive requests and fallback marks a default
   resolver. No callback may reenter the configuration. */
typedef struct nx_mesh_value {
    uint32_t kind;
    nx_option_text text;
    nx_socket_address address;
    size_t group;
    uint8_t fallback;
} nx_mesh_value;
typedef void (*nx_mesh_emit)(void *, const nx_mesh_value *);
typedef struct nx_mesh_status {
    uint8_t connected, needs_login;
    uint16_t region;
} nx_mesh_status;
typedef struct nx_mesh_certificate {
    nx_option_text certificate, private_key;
    int64_t not_before, not_after;
    const nx_option_text *domains;
    size_t count;
} nx_mesh_certificate;
typedef void (*nx_mesh_cert_emit)(void *, const nx_mesh_certificate *);
typedef void (*nx_mesh_done)(void *, int status, unsigned http_status);

#define NX_MESH_OK 0
#define NX_MESH_BAD_DOMAIN 1
#define NX_MESH_FORBIDDEN 2
#define NX_MESH_BAD_REQUEST 3
#define NX_MESH_BAD_KEY 4
#define NX_MESH_HTTP_STATUS 5
#define NX_MESH_DISCONNECTED 6
#define NX_MESH_TIMEOUT 7
#define NX_MESH_SIZE 8
#define NX_MESH_JSON 9
#define NX_MESH_SCHEMA 10

/* Host-owned KDL supplements module options with hostname (defaults to
   the endpoint tag), mtu, ephemeral, optional bootstrap-server, and a
   repeated exit-view for each named egress. The host retains file paths.
   identify runs once after IP prepare, before create. All worker callbacks
   are serialized on its executor. The remaining callbacks accept the IP
   configuration and are safe concurrently until release. One publication
   generation may own many worker views but only one physical endpoint.
   DNS-01 requests are copied. Return 0 for acceptance and exactly one
   deferred completion including on shutdown, nonzero for refusal. */
typedef struct nx_mesh_v1 {
    uint32_t version, size;
    int (*identify)(void *configuration, const nx_mesh_identity *);
    /* Immutable configuration owns returned names. TLS profiles are
       ordered as the primary service followed by configured relays. */
    size_t (*profile_count)(void *configuration);
    nx_option_text (*server_name)(void *configuration, size_t profile);
    size_t channel_count;
    int (*channel)(void *worker, size_t slot, uint64_t now_ns, nx_mesh_channel *plan);
    int (*event)(void *worker, nx_mesh_event *);
    int (*protect)(void *worker, const nx_socket_address *, size_t count);
    /* One-based position of the exit-view in prepare order. Names are
       resolved during binding and never compared in the packet path. */
    int (*send_view)(void *worker, size_t index, uint64_t revision,
                     const nx_ip_packet *, size_t count, uint64_t now_ns);
    int (*query)(void *configuration, nx_option_text name, uint16_t type, uint32_t flags,
                 uint32_t *ttl, nx_mesh_emit, void *context);
    void (*metadata)(void *configuration, nx_mesh_emit, void *context);
    void (*status)(void *configuration, nx_mesh_status *, nx_mesh_emit, void *context);
    int (*known_key)(void *configuration, nx_key_view);
    int (*cert_get)(void *configuration, nx_option_text domain, int64_t now, int64_t valid_for,
                    nx_mesh_cert_emit, void *context);
    int (*cert_store)(void *configuration, nx_option_text domain, const nx_mesh_certificate *);
    int (*set_txt)(void *configuration, nx_option_text domain, nx_option_text value,
                   uint64_t deadline_ns, nx_mesh_done, void *context);
} nx_mesh_v1;

NX_SDK_INLINE const nx_mesh_v1 *nx_protocol_mesh(const nx_protocol_v4 *api) {
    return (const nx_mesh_v1 *)nx_protocol_extension(api, NX_MESH_EXTENSION, NX_MESH_PORT_ABI);
}
NX_SDK_INLINE int nx_mesh_valid(const nx_mesh_v1 *p) {
    return p && p->version == NX_MESH_PORT_ABI && p->size >= sizeof(*p) && p->identify && p->profile_count && p->server_name &&
        p->channel_count && p->channel && p->event && p->protect && p->send_view &&
        p->query && p->metadata && p->status && p->known_key && p->cert_get && p->cert_store && p->set_txt;
}

#ifdef __cplusplus
}
#endif
#endif
