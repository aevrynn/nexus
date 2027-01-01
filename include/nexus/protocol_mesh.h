#ifndef NEXUS_PROTOCOL_MESH_H
#define NEXUS_PROTOCOL_MESH_H

#include "protocol_ip.h"
#include "protocol_http.h"
#include "protocol_services.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Mesh endpoints add authenticated channels, identity and name service to
   an IP port. These tables describe transport and management capabilities.
   They contain no wire formats, private protocol state or executor objects. */
#define NX_MESH_EXTENSION "nexus.mesh"
#define NX_MESH_PORT_ABI 2u
#define NX_MESH_HOST_EXTENSION "nexus.mesh.host"
#define NX_MESH_HOST_ABI 2u
#define NX_MESH_HTTP_ABI 2u
#define NX_MESH_ACTIVITY_EXTENSION "nexus.mesh.activity"
#define NX_MESH_ACTIVITY_ABI 1u
#define NX_MESH_STATE_EXTENSION "nexus.mesh.state"
#define NX_MESH_STATE_ABI 1u
#define NX_MESH_STATE_MAX_BYTES (64u * 1024u)
#define NX_MESH_HOST_TLS_H2 1u
#define NX_MESH_HOST_WEBSOCKET 2u
#define NX_MESH_QUIC_ABI 1u
#define NX_MESH_PATHS_EXTENSION "nexus.mesh.paths"
#define NX_MESH_PATHS_ABI 1u
#define NX_MESH_DIAL_ROLES_EXTENSION "nexus.mesh.dial-roles"
#define NX_MESH_DIAL_ROLES_ABI 1u
#define NX_MESH_DNS_ROUTES_EXTENSION "nexus.mesh.dns-routes"
#define NX_MESH_DNS_ROUTES_ABI 1u

/* A mesh plugin opting into host-driven idle suspension supplies this
   immutable policy after prepare. A positive result requests continuous
   admission for a configured listener, advertised route or exit service.
   Return zero for pure demand; a negative result rejects the configuration. */
typedef struct nx_mesh_activity_v1 {
    uint32_t version, size;
    int (*keep_active)(const void *configuration);
} nx_mesh_activity_v1;

NX_SDK_INLINE const nx_mesh_activity_v1 *nx_mesh_activity(const nx_protocol_v4 *api) {
    const nx_mesh_activity_v1 *p = (const nx_mesh_activity_v1 *)
        nx_protocol_extension(api, NX_MESH_ACTIVITY_EXTENSION, NX_MESH_ACTIVITY_ABI);
    return p && p->size >= sizeof(*p) && p->keep_active ? p : NULL;
}

/* Optional consumer of one private registration record per identity and
   module. Restore runs during preparation, including offline checks.
   The view is temporary. A zero length means no existing record. */
typedef struct nx_mesh_state_v1 {
    uint32_t version, size;
    int (*restore)(void *configuration, nx_key_view state);
} nx_mesh_state_v1;

/* Owner executor only. Submit copies one nonempty record and requests atomic
   replacement on a host I/O worker. A zero ticket means refusal (including
   when another write is in flight). Check the last accepted ticket before
   submitting another. Result is pending (0), committed (1) or failed (-1).
   Write completion wakes the owning worker. Host shutdown drains an
   accepted write before releasing the identity. */
typedef struct nx_mesh_state_host_v1 {
    uint32_t version, size;
    uint64_t (*submit)(void *context, nx_key_view state);
    int (*result)(void *context, uint64_t ticket);
} nx_mesh_state_host_v1;

/* Counts by selected forwarding path, without probing or enumerating peer
   identities. A worker generation of zero denotes no published routing.
   snapshot is called on the control thread, concurrently with the worker. */
typedef struct nx_mesh_path_counts {
    uint64_t generation;
    uint32_t direct, peer_relay, infrastructure_relay, unavailable;
} nx_mesh_path_counts;
typedef struct nx_mesh_paths_v1 {
    uint32_t version, size;
    void (*snapshot)(const void *configuration, nx_mesh_path_counts *out);
} nx_mesh_paths_v1;

/* Immutable names that may override the configured default stream detour.
   Channel plans can use these names in dial_role. */
typedef struct nx_mesh_dial_roles_v1 {
    uint32_t version, size;
    const nx_option_text *roles;
    size_t count;
} nx_mesh_dial_roles_v1;

typedef struct nx_mesh_dns_route_answer {
    nx_ip_address address;
    uint32_t ttl_seconds;
} nx_mesh_dns_route_answer;

/* Optional DNS-learned routes. These functions run on DNS executors and
   they must not reenter the host. match returns zero for an ordinary name,
   otherwise the policy version to which a later answer belongs. submit
   copies a bounded answer and returns a ticket. Zero refuses the answer.
   result returns pending (0), installed (1), or failed (-1).
   release cancels an unprocessed submission and disposes its ticket. */
typedef struct nx_mesh_dns_routes_v1 {
    uint32_t version, size;
    uint64_t (*match)(void *configuration, nx_option_text name);
    uint64_t (*submit)(void *configuration, uint64_t policy, nx_option_text name,
                       const nx_mesh_dns_route_answer *, size_t);
    int (*result)(void *configuration, uint64_t ticket);
    void (*release)(void *configuration, uint64_t ticket);
} nx_mesh_dns_routes_v1;

/* Optional worker-owned QUIC client on a protected Mesh UDP socket.
   Use the shared nx_quic_op and nx_quic_event contract from protocol_runtime.h.
   create verifies the given TLS identity against the chosen trust profile.
   A role with a stream detour is ineligible for direct QUIC.
   SIZE_MAX selects the default trust store. The plugin drives the connection
   and supplies packets from exactly the selected peer. 0 is an invalid id.
   step and close return 1 on success. All state is retired on worker stop. */
typedef struct nx_mesh_quic_v1 {
    uint32_t version, size;
    uint64_t (*create)(void *context, size_t profile, const nx_socket_address *peer,
                       nx_option_text server_name, nx_option_text alpn, nx_option_text dial_role, uint32_t handshake_ms,
                       nx_quic_event, void *user);
    int (*step)(void *context, uint64_t id, nx_quic_op *, size_t count, uint32_t *delay_ms);
    int (*close)(void *context, uint64_t id);
} nx_mesh_quic_v1;

/* The host owns the HTTP/2 client. submit copies header fields. Accepted
   body bytes are borrowed until tx_consumed or release returns 1, or
   destroy returns. end_stream on submit or provide closes the sending
   half after the supplied bytes. provide returns 1 on acceptance, 0 while
   the preceding body is pending. tx_consumed and release return 1 on
   completion. response exposes the first unread segment until consume or
   another operation and reports the receiving half independently using
   remote_end. close marks a fully closed HTTP/2 stream.
   fields emits headers or trailers in order; the callback cannot reenter
   the client and must copy any views it retains. All other int operations
   return 0 on success; negative results denote failure. A client is
   confined to its owning executor. */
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
typedef struct nx_mesh_http_v2 {
    uint32_t version, size;
    nx_mesh_http *(*create)(size_t budget);
    void (*destroy)(nx_mesh_http *);
    int (*submit)(nx_mesh_http *, const nx_http_message *, int end_stream, nx_mesh_request *);
    int (*provide)(nx_mesh_http *, nx_mesh_request, nx_key_view body, int end_stream);
    int (*tx_consumed)(nx_mesh_http *, nx_mesh_request);
    int (*response)(nx_mesh_http *, nx_mesh_request, nx_http_message *);
    int (*fields)(nx_mesh_http *, nx_mesh_request, int trailers, nx_mesh_field, void *);
    int (*consume)(nx_mesh_http *, nx_mesh_request, size_t);
    int (*release)(nx_mesh_http *, nx_mesh_request);
    int (*input)(nx_mesh_http *, const uint8_t *, size_t);
    int (*output)(nx_mesh_http *, uint8_t *, size_t capacity, size_t *written);
    nx_mesh_reply *(*reply)(size_t max_body);
    void (*discard)(nx_mesh_reply *);
    int (*parse)(nx_mesh_reply *, const uint8_t *, size_t, int eof, nx_mesh_field, void *,
                 nx_http_message *out, size_t *consumed);
} nx_mesh_http_v2;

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
    const nx_mesh_http_v2 *http;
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
    const nx_mesh_state_host_v1 *state; /* optional; absent for ephemeral identities */
    uint32_t capabilities; /* NX_MESH_HOST_* flags; check size */
    const nx_mesh_quic_v1 *quic; /* optional direct transport; check size */
    /* Parse requested JSON scalar fields. Unknown fields are validated and ignored. */
    int (*json)(nx_option_text, nx_service_scalar *, size_t);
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
/* Modifier of NX_MESH_TLS. The callback receives bytes only after TLS
   verifies the peer and selects h2 via ALPN. There is no HTTP/1 fallback. */
#define NX_MESH_TLS_H2 64u
/* Modifier of NX_MESH_TLS. The host negotiates an HTTP/1.1 upgrade and
   preserves the boundaries of binary messages, including fragmented input. */
#define NX_MESH_WEBSOCKET 128u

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
    nx_option_text authority, path; /* WebSocket Host and origin-form target */
    nx_option_text dial_role; /* optional configured TLS or TCP stream detour */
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
   For WebSocket, each INPUT is exactly one complete binary message and
   each TRANSFER sends one message (at most 65535 bytes). The plan's
   output_capacity also bounds received messages. RELEASED is the final
   event after cancellation and draining, including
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
typedef struct nx_mesh_v2 {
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
    /* Optional certificate operations. Omit all three when unsupported. */
    int (*cert_get)(void *configuration, nx_option_text domain, int64_t now, int64_t valid_for,
                    nx_mesh_cert_emit, void *context);
    int (*cert_store)(void *configuration, nx_option_text domain, const nx_mesh_certificate *);
    int (*set_txt)(void *configuration, nx_option_text domain, nx_option_text value,
                   uint64_t deadline_ns, nx_mesh_done, void *context);
} nx_mesh_v2;

NX_SDK_INLINE const nx_mesh_v2 *nx_protocol_mesh(const nx_protocol_v4 *api) {
    return (const nx_mesh_v2 *)nx_protocol_extension(api, NX_MESH_EXTENSION, NX_MESH_PORT_ABI);
}
NX_SDK_INLINE int nx_mesh_has_certificates(const nx_mesh_v2 *p) {
    return p && p->version == NX_MESH_PORT_ABI && p->size >= sizeof(*p) &&
        p->cert_get && p->cert_store && p->set_txt;
}
NX_SDK_INLINE int nx_mesh_valid(const nx_mesh_v2 *p) {
    return p && p->version == NX_MESH_PORT_ABI && p->size >= sizeof(*p) && p->identify && p->profile_count && p->server_name &&
        p->channel_count && p->channel && p->event && p->protect && p->send_view &&
        p->query && p->metadata && p->status && p->known_key &&
        (nx_mesh_has_certificates(p) || (!p->cert_get && !p->cert_store && !p->set_txt));
}

#ifdef __cplusplus
}
#endif
#endif
