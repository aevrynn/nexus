#ifndef NEXUS_PROTOCOL_ENDPOINT_H
#define NEXUS_PROTOCOL_ENDPOINT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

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

#ifdef __cplusplus
}
#endif
#endif
