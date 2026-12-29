#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

static atomic_int active;

static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    (void)host;
    int *state = malloc(sizeof(*state));
    if (state) *state = role == NX_SERVICE && length == 4 && !memcmp(options, "fail", 4) ? -1 : 0;
    return state;
}

static void release(void *cfg) {
    if (*(int *)cfg > 0) abort();
    free(cfg);
}

static int start(void *cfg, void *ctx, nx_service_emit emit) {
    if (*(int *)cfg || atomic_exchange(&active, 1)) return -1;
    *(int *)cfg = 1;
    emit(ctx, 0, 42, 1);
    return 0;
}

static void stop(void *cfg) {
    if (*(int *)cfg != 1 || !atomic_exchange(&active, 0)) abort();
    *(int *)cfg = 0;
}

static void *open_session(const void *cfg) {
    (void)cfg;
    return atomic_load(&active) ? calloc(1, sizeof(int)) : NULL;
}

static int handshake(void *session, nx_destination *target, uint8_t *data,
                     size_t capacity, size_t received, size_t *count) {
    (void)target;
    if (capacity < 4) return -1;
    *count = 4;
    switch ((*(int *)session)++) {
    case 0: return NX_READ;
    case 1:
        if (received != 4 || memcmp(data, "ping", 4)) return -1;
        memcpy(data, "pong", 4);
        return NX_WRITE;
    default: return NX_FINISH;
    }
}

NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static const nx_service_v1 service = {NX_SERVICE_ABI, sizeof(nx_service_v1), start, NULL, stop};
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_SERVICE | NX_INBOUND | NX_LOCAL_SERVICE,
        .configure = configure, .release = release, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 4, .service = &service,
    };
    return &api;
}
