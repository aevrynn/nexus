#ifndef NEXUS_PROTOCOL_ENDPOINT_H
#define NEXUS_PROTOCOL_ENDPOINT_H
#include "protocol_ip.h"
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
/* Optional management for a userspace nexus.ip port. Configure the
   identity with nexus.configure(NX_ENDPOINT), including any host task
   services. The lifecycle starts once per executor for the parent identity.
   Each port.create receives the base or derived configuration. Only wake
   may be called from another thread. Notify all live workers when the
   network changes or fails, and the receiving worker on queued input.
   A failed poll, fatal send_ip or host->fail marks the identity failed.
   Revoke wake and finish all calls to it before stop(worker) returns or
   before returning NULL from create. The host supplies no per-port io.

   Workers publish their own increasing nx_ip_network revisions, including
   withdrawals. Keep these separate from the identity's control revision.
   Reject stale send_ip and discard stale receive data even when a worker
   has not yet polled a pending change. */
#define NX_ENDPOINT_CONTROL_EXTENSION "nexus.endpoint-control"
#define NX_ENDPOINT_CONTROL_ABI 1u
typedef struct nx_endpoint_control_v1 {
    uint32_t version, size;
    /* 1 ready, 0 temporarily unavailable, negative on permanent failure.
       Available before any worker starts. The required prefix ends here. */
    int (*network)(void *configuration, nx_endpoint_network *out);
    /* Optional. Called once after workers detach and before release.
       Signal cancellation without waiting, including if never started. */
    void (*stop)(void *configuration);
    /* 1 snapshot for this revision, 0 unavailable or stale, negative on
       reporting error. Reporting failures do not terminate the data plane. */
    int (*status)(void *configuration, uint64_t revision, nx_endpoint_status *out);
    /* Optional pair. Only advertise supported actions. SELECT_EXIT and PING
       have a borrowed target. For other actions it is NULL with zero length.
       Revalidate the target and revision. Login starts the plugin's own
       authentication flow. Return NX_ACTION_* or a negative error. */
    uint32_t actions;
    int (*command)(void *configuration, uint32_t action, uint64_t revision,
                   const char *target, size_t length);
    /* Derive a distinct configuration sharing this identity. No I/O during
       construction. The host stops and releases each view before its parent. */
    void *(*derive_exit)(void *configuration, const char *id, size_t length);
    /* Nonblocking local snapshot. 1 complete, 0 stale, negative error. */
    int (*exits)(void *configuration, uint64_t revision, nx_exit_emit emit, void *context);
} nx_endpoint_control_v1;

#define NX_ENDPOINT_CONTROL_HAS(table, field) \
    ((table)->size >= offsetof(nx_endpoint_control_v1, field) + sizeof((table)->field))

NX_SDK_INLINE int nx_endpoint_control_valid(const nx_endpoint_control_v1 *c) {
    return c && c->version == NX_ENDPOINT_CONTROL_ABI &&
           NX_ENDPOINT_CONTROL_HAS(c, network) && c->network &&
           (!NX_ENDPOINT_CONTROL_HAS(c, actions) || !c->actions ||
            (NX_ENDPOINT_CONTROL_HAS(c, command) && c->command));
}

NX_SDK_INLINE const nx_endpoint_control_v1 *nx_protocol_endpoint_control(const nx_protocol_v4 *api) {
    return (const nx_endpoint_control_v1 *)nx_protocol_extension(
        api, NX_ENDPOINT_CONTROL_EXTENSION, NX_ENDPOINT_CONTROL_ABI);
}

#ifdef __cplusplus
}
#endif
#endif
