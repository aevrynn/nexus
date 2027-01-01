#ifndef NEXUS_PROTOCOL_QUIC_PROFILE_H
#define NEXUS_PROTOCOL_QUIC_PROFILE_H
#include "protocol_quic_forward.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_QUIC_PROFILE_EXTENSION "nexus.quic-profile"
#define NX_QUIC_PROFILE_ABI 1u
enum nx_quic_cc { NX_QUIC_CUBIC, NX_QUIC_BBR, NX_QUIC_RENO };
enum nx_quic_retry { NX_QUIC_RETRY_ALWAYS, NX_QUIC_RETRY_AUTO, NX_QUIC_RETRY_OFF };
enum nx_quic_settings_flags {
    NX_QUIC_HTTP3 = 1, NX_QUIC_DATAGRAMS = 2, NX_QUIC_ZERO_RTT = 4,
    NX_QUIC_NO_PMTUD = 8, NX_QUIC_POOL_TCP = 16, NX_QUIC_POOL_UDP = 32,
    NX_QUIC_DEFER_CREDIT = 64, NX_QUIC_LINK = 128,
    NX_QUIC_FIXED_UDP = 256, NX_QUIC_STREAMS = 512, NX_QUIC_LISTENER = 1024
};
/* Filled during prepare. Transport options are immutable after prepare.
   A zero initial.data requests the standard transport windows. Optional
   fields are zero except retry_rate, where UINT32_MAX means automatic.
   The listener flag disambiguates a bidirectional NX_ENDPOINT role.
   Document roots and ALPN bytes are borrowed through descriptor.release(). */
typedef struct nx_quic_settings {
    uint32_t flags, congestion, retry, retry_burst, retry_rate;
    uint32_t handshake_ms, idle_ms, keepalive_ms, pool_idle_ms;
    size_t native_bytes, max_payload, max_sessions, max_streams;
    size_t retry_threshold, unauthenticated_limit;
    size_t initial_stream, max_stream, initial_connection, max_connection;
    nx_quic_window initial;
    nx_option_text document_root;
    size_t prefix;
    uint32_t path_selection;
    nx_option_text alpn;
    size_t queued_packets; /* outbound receive queue, zero for host default */
} nx_quic_settings;

/* Configuration is immutable and shared. The host calls release in the
   root descriptor after every connection and path has drained. Optional
   path and transform operations run at the outer UDP boundary before
   QUIC demultiplexing, including Retry and handshake datagrams.
   transform modifies only its own prefix and the payload in place.
   next_port returns a physical port and arms the next delay in ms. */
typedef struct nx_quic_profile_v1 {
    uint32_t version, size;
    void *(*prepare)(const nx_host_v1 *, uint32_t role, const nx_options_v1 *, nx_quic_settings *);
    int (*transform)(const void *, int sending, uint8_t *packet, size_t length);
    uint16_t (*next_port)(const void *, uint16_t current, uint32_t *delay_ms);
    int (*contains_port)(const void *, uint16_t port);
    /* Optional shared payload budget for completed datagrams retained in
       the host's outbound receive queue. A successful reserve returns zero.
       The host releases every reserved byte on consume or cancellation.
       Both operations run on any worker with the immutable configuration. */
    int (*reserve_payload)(const void *, size_t bytes);
    void (*release_payload)(const void *, size_t bytes);
} nx_quic_profile_v1;

NX_SDK_INLINE int nx_quic_profile_valid(const nx_quic_profile_v1 *profile,
                                        const nx_quic_tunnel_v1 *tunnel) {
    return profile && profile->version == NX_QUIC_PROFILE_ABI &&
        profile->size >= sizeof(*profile) && profile->prepare &&
        (!profile->reserve_payload || profile->release_payload) &&
        tunnel && tunnel->version == NX_QUIC_TUNNEL_ABI &&
        tunnel->size >= sizeof(*tunnel) &&
        tunnel->send && tunnel->close_udp &&
        (!tunnel->pending || (tunnel->accepted && tunnel->cancel_send));
}

#ifdef __cplusplus
}
#endif
#endif
