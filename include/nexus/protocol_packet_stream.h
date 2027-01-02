#ifndef NEXUS_PROTOCOL_PACKET_STREAM_H
#define NEXUS_PROTOCOL_PACKET_STREAM_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bind requirements once against the selected carrier and retain them
   through teardown. Detachable streams require a bidirectional TLS handoff,
   excluding kTLS, framing upgrades and multiplexing above TLS. */
#define NX_STREAM_CONSTRAINTS_EXTENSION "nexus.stream_constraints"
#define NX_STREAM_CONSTRAINTS_ABI 1u
#define NX_REQUIRE_TLS 1u
#define NX_REQUIRE_TLS13 2u
#define NX_REQUIRE_DETACHABLE 4u
#define NX_REQUIRE_NO_HTTP_TUNNEL 8u
#define NX_REQUIRE_NO_HTTP_CHANNEL 16u
#define NX_REQUIRE_NO_MUX 32u
#define NX_REQUIRE_NO_CARRIER_TRANSFORM 64u
#define NX_REQUIRE_NO_WEBSOCKET 128u
#define NX_REQUIRE_TLS_OR_HTTP_CHANNEL 256u
#define NX_STREAM_DIRECT_INPUT 1u
#define NX_STREAM_DIRECT_OUTPUT 2u
typedef struct nx_stream_constraints_v1 {
    uint32_t version, size;
    uint32_t (*requirements)(const void *configuration);
    /* Optional profile-specific initial scratch. Zero selects the root
       default. A larger allocation must fit the declared handshake limit. */
    uint32_t (*handshake_capacity)(const void *configuration);
    /* Called once after a successful handshake on a non-pooled byte filter.
       Skip decode and/or encode, including their final calls. The host still
       delivers early input, calls result and half-closes the carrier. */
    uint32_t (*direct)(const void *session);
} nx_stream_constraints_v1;
NX_SDK_INLINE const nx_stream_constraints_v1 *nx_protocol_constraints(const nx_protocol_v4 *api) {
    return (const nx_stream_constraints_v1 *)nx_protocol_extension(api, NX_STREAM_CONSTRAINTS_EXTENSION,
                                                                  NX_STREAM_CONSTRAINTS_ABI);
}
NX_SDK_INLINE int nx_stream_constraints_valid(const nx_stream_constraints_v1 *c) {
    return c && c->version == NX_STREAM_CONSTRAINTS_ABI && c->size >= offsetof(nx_stream_constraints_v1, requirements) + sizeof(c->requirements) && c->requirements;
}

/* Optional preface for a framed datagram stream. The host binds this once,
   borrows caller buffers and consumes only the reported prefix. With no
   preface table, the stream starts directly with its first datagram. */
#define NX_PACKET_PREFACE_EXTENSION "nexus.packet_preface"
#define NX_PACKET_PREFACE_ABI 1u
#define NX_PACKET_PREFACE_CAPACITY 260u
typedef struct nx_packet_preface_v1 {
    uint32_t version, size;
    /* Returns the prefix size, or zero for an invalid target or capacity. */
    size_t (*write)(const nx_destination *, uint32_t connected, uint8_t *, size_t);
    /* NX_READ_PREFIX means the input prefix is incomplete. NX_READY returns
       the consumed bytes, destination and fixed-peer mode. */
    int (*read)(const uint8_t *, size_t, size_t *consumed, nx_destination *, uint32_t *connected);
} nx_packet_preface_v1;
NX_SDK_INLINE const nx_packet_preface_v1 *nx_protocol_packet_preface(const nx_protocol_v4 *api) {
    return (const nx_packet_preface_v1 *)nx_protocol_extension(api, NX_PACKET_PREFACE_EXTENSION, NX_PACKET_PREFACE_ABI);
}
NX_SDK_INLINE int nx_packet_preface_valid(const nx_packet_preface_v1 *p) {
    return p && p->version == NX_PACKET_PREFACE_ABI && p->size >= sizeof(*p) && p->write && p->read;
}

/* An outbound setup whose control stream owns a separate datagram socket.
   The setup receives NX_UDP with an empty target for the association.
   The host protects, binds and drives the socket and monitors the stream.
   The peer from bound() is numeric. An unspecified address means the
   address of the control stream peer, with the returned port. */
#define NX_DATAGRAM_SOCKET_EXTENSION "nexus.datagram_socket"
#define NX_DATAGRAM_SOCKET_ABI 1u
typedef struct nx_datagram_socket_v1 {
    uint32_t version, size;
    size_t headroom; /* maximum header size, 1..65535 */
    /* Called once after NX_READY and before wiping the setup scratch.
       Return NX_READY with the peer or a negative status to reject it. */
    int (*bound)(const uint64_t *scratch, nx_socket_address *peer);
    /* Emit one header for the target. Zero indicates a rejected target. */
    size_t (*header)(const nx_destination *, uint8_t *, size_t);
    /* NX_READY returns the source and the offset of a borrowed payload.
       The datagram ends at the end of input. Other statuses drop it. */
    int (*receive)(const uint8_t *, size_t, nx_destination *, size_t *payload_offset);
} nx_datagram_socket_v1;

NX_SDK_INLINE const nx_datagram_socket_v1 *nx_protocol_datagram_socket(const nx_protocol_v4 *api) {
    return (const nx_datagram_socket_v1 *)nx_protocol_extension(api, NX_DATAGRAM_SOCKET_EXTENSION, NX_DATAGRAM_SOCKET_ABI);
}
NX_SDK_INLINE int nx_datagram_socket_valid(const nx_datagram_socket_v1 *api) {
    return api && api->version == NX_DATAGRAM_SOCKET_ABI && api->size >= sizeof(*api) &&
           api->headroom && api->headroom <= 65535 && api->bound && api->header && api->receive;
}

/* Packet associations on a duplex byte stream. The stream owns handshakes,
   record protection and I/O. An association owns packet framing, channel
   assignment, source authorization and sequence numbers. */
#define NX_PACKET_STREAM_EXTENSION "nexus.packet_stream"
#define NX_PACKET_STREAM_ABI 1u
#define NX_ASSOC_SHARED 1u
#define NX_ASSOC_FIXED 2u
#define NX_ASSOC_ADDRESSED 3u
#define NX_ASSOC_DIAL 1u
#define NX_ASSOC_LISTEN 2u
#define NX_ASSOC_ROUTED 3u

#define NX_ASSOC_PAYLOAD 1u
#define NX_ASSOC_OPEN 2u
#define NX_ASSOC_END 4u
#define NX_ASSOC_ERROR 8u
#define NX_ASSOC_CONTROL 16u

#define NX_ASSOC_SKIP 10
#define NX_ASSOC_ROTATE 11
#define NX_ASSOC_UNKNOWN 12
#define NX_ASSOC_DENIED 13
#define NX_ASSOC_DUPLICATE 14
#define NX_ASSOC_FULL 15

/* flow and generation are opaque to the host. A nonzero handover key
   permits reuse of a detached physical port within this principal and
   transport policy only. OPEN without PAYLOAD does not deliver a packet.
   PAYLOAD with zero payload_size delivers one empty packet. */
typedef struct nx_association {
    uint64_t flow, generation, handover;
    uint32_t flags;
    nx_destination peer;
    size_t payload_offset, payload_size;
} nx_association;

typedef struct nx_packet_stream_v1 {
    uint32_t version, size;
    uint32_t headroom, tailroom;
    /* Select shared, fixed-peer or independently addressed framing.
       session is NULL for outbound selection. Only SHARED uses this
       codec. FIXED and ADDRESSED use the standard packet stream codecs. */
    uint32_t (*kind)(const void *configuration, const void *session);
    /* One owner per byte stream. Session is NULL on a dial. Only the
       configuration lives through destroy. Listener limit 0 is unlimited. */
    void *(*open)(const void *configuration, const void *session, uint32_t role, size_t limit);
    void (*destroy)(void *state);
    /* Input starts at the frame boundary. NX_READ requests required total
       bytes, without changing state. All other nonnegative results consume
       required bytes. NX_READY gives a complete event. Payload offsets refer
       to input, including for multiple frames in one receive. CONTROL
       requests a reply via encode before processing the next frame. */
    int (*receive)(void *state, const uint8_t *input, size_t length, size_t *required, nx_association *event);
    /* Encode in the supplied headroom and tailroom. On a dial flow zero
       lets the module select the live channel or open a new one. ROTATE
       requests a fresh physical connection before retrying this packet.
       Commit a nonzero transaction once, after the entire write. Serialize
       receive with outstanding transactions. A short write is terminal. */
    int (*encode)(void *state, const nx_association *event, nx_buffer *wire, uint64_t *transaction);
    int (*finish)(void *state, uint64_t transaction, int success);
    /* Direct listeners use a port per channel. Only a completed send can
       authorize a peer for that generation. Never reuse a stale token. */
    int (*sent)(void *state, const nx_association *event);
    int (*accepts)(void *state, const nx_association *event);
    int (*retire)(void *state, uint64_t flow, uint64_t generation);
} nx_packet_stream_v1;

NX_SDK_INLINE const nx_packet_stream_v1 *nx_protocol_packet_stream(const nx_protocol_v4 *api) {
    return (const nx_packet_stream_v1 *)nx_protocol_extension(api, NX_PACKET_STREAM_EXTENSION, NX_PACKET_STREAM_ABI);
}
NX_SDK_INLINE int nx_packet_stream_valid(const nx_packet_stream_v1 *api) {
    return api && api->version == NX_PACKET_STREAM_ABI && api->size >= sizeof(*api) &&
        api->headroom <= 65535 && api->tailroom <= 65535 &&
        api->kind && api->open && api->destroy && api->receive && api->encode && api->finish &&
        api->sent && api->accepts && api->retire;
}
#ifdef __cplusplus
}
#endif
#endif
