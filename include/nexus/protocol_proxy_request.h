#ifndef NEXUS_PROTOCOL_PROXY_REQUEST_H
#define NEXUS_PROTOCOL_PROXY_REQUEST_H
#include "protocol_packet_stream.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_PROXY_REQUEST_EXTENSION "nexus.proxy_request"
#define NX_PROXY_REQUEST_ABI 2u
#define NX_PROXY_REQUEST_MAX 1024u

/* Transient access to listener credentials and principal admission.
   The plugin determines the wire authentication method and consumes the
   exchange. The host checks both fields, authorizes a principal, and
   retains neither borrowed input. The table is valid for one step. */
typedef struct nx_proxy_credentials {
    void *context; /* NULL when authentication is disabled */
    int (*authenticate)(void *, nx_option_text user, nx_option_text password);
} nx_proxy_credentials;

/* Generic routing outcome reported after successful wire admission. */
#define NX_PROXY_CONNECTED 0u
#define NX_PROXY_FAILURE 1u
#define NX_PROXY_DENIED 2u
#define NX_PROXY_NETWORK_UNREACHABLE 3u
#define NX_PROXY_HOST_UNREACHABLE 4u
#define NX_PROXY_REFUSED 5u
#define NX_PROXY_TIMEOUT 6u
#define NX_PROXY_COMMAND_UNSUPPORTED 7u
#define NX_PROXY_ADDRESS_UNSUPPORTED 8u

/* Datagram receive errors. Hosts drop every rejected datagram before a
   source is learned. The codes are also suitable for local diagnostics. */
#define NX_PROXY_DATAGRAM_INCOMPLETE (-1)
#define NX_PROXY_DATAGRAM_INVALID_HEADER (-2)
#define NX_PROXY_DATAGRAM_UNSUPPORTED_FRAGMENT (-3)
#define NX_PROXY_DATAGRAM_UNSUPPORTED_ADDRESS (-4)
#define NX_PROXY_DATAGRAM_INVALID_ADDRESS (-5)

typedef struct nx_proxy_request_v2 {
    uint32_t version, size;
    size_t capacity, reply_capacity; /* bounded exchange and reply buffers */
    /* Mixed listeners call this once with the first undecoded byte. Pure
       request listeners enter step directly. Return 1 to select this role. */
    int (*matches)(uint8_t first);
    /* A call with zero scratch and no received bytes starts admission.
       NX_READ_PREFIX asks for count total bytes, preserving prior bytes.
       NX_WRITE sends count bytes from the same buffer, then resumes with
       zero received bytes. NX_READY returns a target and consumes the
       entire requested prefix. A negative result closes the stream.
       Scratch has no ownership or borrowed pointers. No call sees bytes
       beyond the prefix that the plugin requested. */
    int (*step)(uint64_t *scratch, const nx_proxy_credentials *, nx_destination *,
                uint8_t *buffer, size_t capacity, size_t received, size_t *count);
    /* Encode the result of dial or datagram bind into host storage. A null
       address selects the protocol's unspecified address. Return zero on
       error, otherwise the length of the reply. */
    size_t (*reply)(uint32_t outcome, const nx_socket_address *, uint8_t *, size_t capacity);
    /* Both callbacks are present if the carrier supports UDP. These use
       the same packet grammar as the socket-associated outbound role. */
    size_t datagram_headroom;
    size_t (*datagram_header)(const nx_destination *, uint8_t *, size_t);
    int (*datagram_receive)(const uint8_t *, size_t, nx_destination *, size_t *payload_offset);
} nx_proxy_request_v2;

NX_SDK_INLINE const nx_proxy_request_v2 *nx_protocol_proxy_request(const nx_protocol_v4 *api) {
    return (const nx_proxy_request_v2 *)nx_protocol_extension(api, NX_PROXY_REQUEST_EXTENSION, NX_PROXY_REQUEST_ABI);
}

NX_SDK_INLINE int nx_proxy_request_valid(const nx_proxy_request_v2 *api) {
    return api && api->version == NX_PROXY_REQUEST_ABI && api->size >= sizeof(*api) &&
           api->capacity && api->capacity <= NX_PROXY_REQUEST_MAX &&
           api->reply_capacity && api->reply_capacity <= NX_PROXY_REQUEST_MAX && api->matches && api->step && api->reply &&
           (api->datagram_headroom ? api->datagram_headroom <= NX_PROXY_REQUEST_MAX &&
             api->datagram_header && api->datagram_receive : !api->datagram_header && !api->datagram_receive);
}

#ifdef __cplusplus
}
#endif
#endif
