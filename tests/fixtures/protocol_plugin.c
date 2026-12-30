/* Loopback-only test codec. The seven-byte handshake authenticates nothing. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>

struct mesh_fixture {
    uint32_t role;
#ifdef FIXTURE_MESH_RUNTIME
    const nx_quic_v1 *quic; uint64_t conn;
#endif
    int login, pending, west, children;
    struct mesh_fixture *parent;
    uint64_t revision;
    nx_endpoint_wake wake;
    void *context;
    uint32_t worker;
    uint8_t packet[1420];
    size_t length;
};

#ifdef FIXTURE_RUNTIME
struct runtime_fixture {
    uint32_t role;
    const nx_runtime_v1 *api;
    nx_task_scope *scope;
    uint64_t generation, resolve, cancel, post, stale, fresh, shutdown;
    unsigned flags, stopping, drained, rounds;
    uint64_t prior[2];
};

static void completed(void *user, uint64_t task, uint64_t generation, int status,
                      const nx_ip_address *addresses, size_t count) {
    struct runtime_fixture *r = user;
    if (r->drained || r->api->cancel(r->scope, task)) abort();
    if (task == r->resolve) {
        if (status != NX_TASK_OK || !addresses || !count || generation != 1) abort();
        int loopback = 0;
        for (size_t i = 0; i < count; ++i)
            if ((addresses[i].family == 4 && addresses[i].bytes[0] == 127) ||
                (addresses[i].family == 6 && addresses[i].bytes[15] == 1)) loopback = 1;
        if (!loopback) abort();
        r->flags |= 1;
    } else {
        if (addresses || count) abort();
        if (task == r->cancel && status == NX_TASK_CANCELLED) r->flags |= 2;
        else if (task == r->post && status == NX_TASK_OK) {
            if (++r->rounds == 512) r->flags |= 4;
            else {
                r->prior[r->rounds % 2] = task;
                r->post = r->api->schedule(r->scope, generation, 0, completed, r);
                if (!r->post || r->api->cancel(r->scope, r->prior[0]) ||
                    r->api->cancel(r->scope, r->prior[1])) abort();
            }
        }
        else if (task == r->stale && status == NX_TASK_STALE && generation == 1) r->flags |= 8;
        else if (task == r->fresh && status == NX_TASK_OK && generation == r->generation) r->flags |= 16;
        else if (task == r->shutdown && r->stopping && status == NX_TASK_CANCELLED) r->flags |= 32;
        else abort();
    }
}

static void runtime_start(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct runtime_fixture *r = cfg;
    if (getenv("NX_FIXTURE_CHECK") || r->scope || generation != 1) abort();
    r->scope = scope;
    r->generation = generation;
    if (r->api->resolve(scope, generation, "bad..name", 9, 100, completed, r) ||
        r->api->resolve(scope, generation, "localhost", 9, 0, completed, r) ||
        r->api->schedule(scope, generation, 0, NULL, r)) abort();
    r->resolve = r->api->resolve(scope, generation, "localhost", 9, 3000, completed, r);
    r->cancel = r->api->resolve(scope, generation, "localhost", 9, 3000, completed, r);
    r->post = r->api->schedule(scope, generation, 0, completed, r);
    r->stale = r->api->schedule(scope, generation, 60000, completed, r);
    if (!r->resolve || !r->cancel || !r->post || !r->stale || !r->api->cancel(scope, r->cancel) ||
        r->api->cancel(scope, r->cancel) || r->flags) abort();
}

static void runtime_network(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct runtime_fixture *r = cfg;
    if (r->scope != scope || generation <= r->generation ||
        r->api->schedule(scope, r->generation, 1, completed, r)) abort();
    r->generation = generation;
    r->fresh = r->api->schedule(scope, generation, 1, completed, r);
    r->shutdown = r->api->schedule(scope, generation, 60000, completed, r);
    if (!r->fresh || !r->shutdown) abort();
}

static void runtime_stop(void *cfg, nx_task_scope *scope) {
    struct runtime_fixture *r = cfg;
    if (r->scope != scope || r->stopping++ || r->api->schedule(scope, r->generation, 0, completed, r)) abort();
}

static void runtime_drained(void *cfg, nx_task_scope *scope) {
    struct runtime_fixture *r = cfg;
    if (r->scope != scope || !r->stopping || r->drained++ || r->flags != 63) abort();
}

static const nx_lifecycle_v1 lifecycle = {
#ifdef BAD_RUNTIME
    NX_RUNTIME_ABI + 1,
#else
    NX_RUNTIME_ABI,
#endif
    sizeof(nx_lifecycle_v1), runtime_start, runtime_network, runtime_stop, runtime_drained
};
#endif

struct connection {
    uint32_t role;
    unsigned step, waited, flags;
    uint8_t position, interrupted;
};

static int check_crypto(const nx_crypto_v1 *api) {
    if (!nx_crypto_v1_valid(api)) return 0;
    uint8_t key[32] = {0}, nonce[24] = {0}, buf[40] = {0};
    /* NIST AES-GCM, empty plaintext and AAD. */
    static const uint8_t tag[] = {0x58,0xe2,0xfc,0xce,0xfa,0x7e,0x30,0x61,
                                  0x36,0x7f,0x1d,0x57,0xa4,0xe7,0x45,0x5a};
    if (api->create(0, key, 32) || api->create(NX_AES_128_GCM, key, 32)) return 0;
    for (uint32_t id = NX_AES_128_GCM; id <= NX_XCHACHA20_POLY1305; ++id) {
        nx_aead *ctx = api->create(id, key, id == NX_AES_128_GCM ? 16 : 32);
        if (!ctx) return 0;
        size_t n = id == NX_XCHACHA20_POLY1305 ? 24 : 12;
        size_t size = id == NX_AES_128_GCM ? 0 : 5;
        nx_buffer block = {buf, 2 + size + 15, 2, size};
        memcpy(buf + 2, "hello", size);
        int ok = api->seal(ctx, &block, nonce, n, NULL, 0) < 0 && block.length == size;
        ++block.capacity;
        ok = ok && api->seal(ctx, &block, nonce, n, NULL, 0) == 0 && block.length == size + 16 &&
             (size || !memcmp(buf + 2, tag, 16));
        uint8_t saved[21];
        memcpy(saved, buf + 2, size + 16);
        buf[2] ^= 1;
        ok = ok && api->open(ctx, &block, nonce, n, NULL, 0) < 0;
        memcpy(buf + 2, saved, size + 16);
        ok = ok && api->open(ctx, &block, nonce, n, NULL, 0) == 0 && block.length == size &&
             !memcmp(buf + 2, "hello", size);
        api->destroy(ctx);
        if (!ok) return 0;
    }
    /* RFC 5869 A.3, first 16 bytes. */
    static const uint8_t expected[] = {0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,
                                       0x71,0x5f,0x80,0x2a,0x06,0x3c,0x5a,0x31};
    memset(key, 0x0b, 22);
    if (api->hkdf_sha256(buf, 16, key, 22, NULL, 0, NULL, 0) ||
        memcmp(buf, expected, 16) || api->hkdf_sha256(key, 16, key, 22, NULL, 0, NULL, 0) >= 0) return 0;
    api->cleanse(key, sizeof(key));
    return !memcmp(key, (uint8_t[32]){0}, sizeof(key));
}

static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    if (!host || host->version != NX_HOST_ABI || host->size < sizeof(nx_host_v1) ||
        !host->monotonic_ms || !host->secure_random || !check_crypto(host->crypto)) return NULL;
    uint64_t start = host->monotonic_ms();
    uint8_t sample[16];
    if (host->secure_random(sample, sizeof(sample)) || host->secure_random(NULL, 0) ||
        host->secure_random(NULL, 1) >= 0 || host->monotonic_ms() < start) return NULL;
#ifdef FIXTURE_RUNTIME
    if (role != NX_INBOUND || !host->runtime || host->runtime->version != NX_RUNTIME_ABI ||
        host->runtime->size < sizeof(nx_runtime_v1) || !host->runtime->resolve ||
        !host->runtime->schedule || !host->runtime->cancel) return NULL;
    struct runtime_fixture *r = calloc(1, sizeof(*r));
    if (r) { r->role = role; r->api = host->runtime; }
    return r;
#endif
    const char *expected = role == NX_INBOUND ? "server" : role == NX_ENDPOINT ? "mesh" : "client";
    int login = role == NX_ENDPOINT && length == 5 && !memcmp(options, "login", 5);
    if (login) expected = "login";
    if (length != strlen(expected) || memcmp(options, expected, length)) return NULL;
    uint32_t *config = calloc(1, role == NX_ENDPOINT ? sizeof(struct mesh_fixture) : sizeof(*config));
    if (config) *config = role;
    if (config && role == NX_ENDPOINT) {
#ifdef FIXTURE_MESH_RUNTIME
        ((struct mesh_fixture *)config)->quic = host->runtime->quic;
#endif
        ((struct mesh_fixture *)config)->login = login;
        ((struct mesh_fixture *)config)->revision = login ? 0 : 1;
    }
    return config;
}

static void *open_session(const void *config) {
    struct connection *s = calloc(1, sizeof(*s));
    if (s) s->role = *(const uint32_t *)config;
#ifdef FIXTURE_RUNTIME
    if (s) s->flags = ((const struct runtime_fixture *)config)->flags;
#endif
    return s;
}

static int handshake(void *opaque, nx_destination *d, uint8_t *buf,
                     size_t capacity, size_t received, size_t *count) {
    struct connection *s = opaque;
    if (capacity != 7) return -1;
#ifdef FIXTURE_RUNTIME
    if (s->step++) return -1;
    buf[0] = (uint8_t)s->flags;
    *count = 1;
    return NX_WRITE;
#endif
#ifdef FIXTURE_WAIT_MS
    if (!s->waited++) {
        buf[0] = 0x57;
        *count = 1;
        return NX_WRITE;
    }
    if (s->waited == 2) {
        *count = FIXTURE_WAIT_MS;
#else
    if (!s->waited++) {
        *count = 1;
#endif
        return NX_WAIT;
    }
    if (s->role == NX_OUTBOUND) {
        switch (s->step++) {
        case 0:
            if (d->network == NX_TCP && (d->family != 4 || d->length != 4)) return -1;
            buf[0] = d->network;
            memcpy(buf + 1, d->host, 4);
            buf[5] = (uint8_t)(d->port >> 8);
            buf[6] = (uint8_t)d->port;
            *count = 7;
            return NX_WRITE;
        case 1:
            *count = 1;
            return NX_READ;
        default:
            return received == 1 && buf[0] == 0x7e ? NX_READY : -1;
        }
    }
    switch (s->step++) {
    case 0:
        *count = 7;
        return NX_READ;
    case 1:
        if (received != 7 || (buf[0] != NX_TCP && buf[0] != NX_UDP)) return -1;
        d->network = buf[0];
        d->family = d->length = 4;
        memcpy(d->host, buf + 1, 4);
        d->port = (uint16_t)((buf[5] << 8) | buf[6]);
        if (d->network == NX_TCP && d->host[0] != 127) return -1;
        buf[0] = 0x7e;
        *count = 1;
        return NX_WRITE;
    default:
        return NX_READY;
    }
}

/* Force the NX_MORE drain path even on short application writes. */
static int transform(void *opaque, nx_io *io, int final) {
    (void)opaque;
    (void)final;
    size_t n = io->available < io->capacity ? io->available : io->capacity;
#ifdef IN_PLACE
    if (io->input != io->output && n > 251) n = 251;
#else
    if (n > 251) n = 251;
#endif
    for (size_t i = 0; i < n; ++i) io->output[i] = io->input[i] ^ 0xa5;
    io->consumed = io->produced = n;
    return n == io->available ? NX_READY : NX_MORE;
}

static const char *principal(void *s, size_t *length) {
    (void)s;
    *length = 6;
    return "tester";
}

static int result(void *s, int connected, uint8_t *out, size_t capacity, size_t *written) {
    (void)s;
    (void)out;
    if (capacity != 1) return -1;
    *written = 0;
    return connected ? NX_READY : -1;
}

static int network(void *cfg, nx_endpoint_network *out) {
    if (*(uint32_t *)cfg != NX_ENDPOINT) return -1;
    if (((struct mesh_fixture *)cfg)->login) return 0;
    *out = (nx_endpoint_network){.revision = ((struct mesh_fixture *)cfg)->revision, .has_ipv4 = 1, .ipv4 = {10, 99, 2, 1}};
    return 1;
}
static int failed(void *cfg) { return cfg == NULL; }
static int bind_worker(void *cfg, uint32_t worker, uint16_t mtu, nx_endpoint_wake wake, void *ctx) {
    struct mesh_fixture *mesh = cfg;
    if (!mesh || mtu != 1420 || !wake || !ctx || mesh->wake) return -1;
    mesh->wake = wake;
    mesh->context = ctx;
    mesh->worker = worker;
    return 0;
}
static void unbind_worker(void *cfg, uint32_t worker) {
    struct mesh_fixture *mesh = cfg;
    if (worker == mesh->worker) mesh->wake = NULL;
}
static int send_ip(void *cfg, uint32_t worker, uint64_t revision, const uint8_t *packet, size_t length) {
    struct mesh_fixture *mesh = cfg;
    if (worker != mesh->worker || revision != 1 || length < 28 || length > sizeof(mesh->packet) ||
        packet[0] != 0x45 || packet[9] != 17 || !mesh->wake) return -1;
    if (mesh->length) return 0;
    // Reverse both address/port pairs. Their checksum sums are unchanged.
    memcpy(mesh->packet, packet, length);
    memcpy(mesh->packet + 12, packet + 16, 4);
    memcpy(mesh->packet + 16, packet + 12, 4);
    memcpy(mesh->packet + 20, packet + 22, 2);
    memcpy(mesh->packet + 22, packet + 20, 2);
    mesh->length = length;
    mesh->wake(mesh->context);
    return 1;
}
static int receive_batch(void *cfg, uint32_t worker, uint64_t revision, uint8_t *data,
                         uint16_t mtu, uint16_t *lengths, size_t capacity) {
    struct mesh_fixture *mesh = cfg;
    if (worker != mesh->worker || revision != 1 || capacity < 2 || mtu != 1420) return -1;
    if (!mesh->length) return 0;
    for (size_t i = 0; i < 2; ++i) {
        memcpy(data + i * mtu, mesh->packet, mesh->length);
        lengths[i] = (uint16_t)mesh->length;
    }
    mesh->length = 0;
    return 2;
}
static int status(void *cfg, uint64_t revision, nx_endpoint_status *out) {
    if (out->version != NX_STATUS_ABI || out->size < sizeof(*out)) return -1;
    if (((struct mesh_fixture *)cfg)->login) {
        out->flags = NX_STATUS_NEEDS_LOGIN;
        return revision == 0 ? 1 : -1;
    }
    struct mesh_fixture *m = cfg;
    out->flags = NX_STATUS_LATENCY | NX_STATUS_PEERS | (m->pending ? NX_STATUS_PENDING : 0);
    out->latency_ms = 17;
    out->peers = 0;
    return revision == m->revision ? 1 : -1;
}
static int command(void *cfg, uint32_t action, uint64_t revision) {
    struct mesh_fixture *m = cfg;
    if (revision != (m->login ? 0 : m->revision)) return NX_ACTION_STALE;
    if (m->pending && action != NX_ENDPOINT_CANCEL) return NX_ACTION_BUSY;
    if (action == NX_ENDPOINT_LOGIN && m->login) {
        m->login = 0;
        ++m->revision;
    } else if (action == NX_ENDPOINT_LOGOUT && !m->login) {
        m->login = 1;
    } else if (action == NX_ENDPOINT_RECONNECT && !m->login) {
        m->pending = 1;
    } else if (action == NX_ENDPOINT_CANCEL && m->pending) {
        m->pending = 0;
    } else if (action == NX_ENDPOINT_CLOSE_IDLE) {
        return NX_ACTION_ACCEPTED;
    } else return NX_ACTION_UNAVAILABLE;
    if (m->wake) m->wake(m->context);
    return NX_ACTION_ACCEPTED;
}
static int exit_id(const char *id, size_t size) {
    if (size != 4) return -1;
    return !memcmp(id, "west", 4) ? 1 : !memcmp(id, "east", 4) ? 0 : -1;
}
static void *derive(void *cfg, const char *id, size_t size) {
    struct mesh_fixture *base = cfg;
    int west = exit_id(id, size);
    if (west < 0 || base->parent) return NULL;
    struct mesh_fixture *view = calloc(1, sizeof(*view));
    if (!view) return NULL;
    view->role = NX_ENDPOINT;
    view->parent = base;
    view->west = west;
    view->revision = 1;
    ++base->children;
    return view;
}
static int exits(void *cfg, uint64_t revision, nx_exit_emit emit, void *ctx) {
    struct mesh_fixture *m = cfg;
    if (m->login || revision != m->revision) return 0;
    return emit(ctx, "east", 4, !m->west) || emit(ctx, "west", 4, m->west) ? -1 : 1;
}
static int submit_target(void *cfg, uint32_t action, uint64_t revision, const char *id, size_t size) {
    struct mesh_fixture *m = cfg;
    if (m->login || revision != m->revision) return NX_ACTION_STALE;
    if (m->pending) return NX_ACTION_BUSY;
    int west = exit_id(id, size);
    if (west < 0) return NX_ACTION_UNAVAILABLE;
    if (action == NX_ENDPOINT_PING) m->pending = 1;
    else if (action == NX_ENDPOINT_SELECT_EXIT && !m->parent) {
        m->west = west;
        ++m->revision;
    } else return NX_ACTION_UNAVAILABLE;
    return NX_ACTION_ACCEPTED;
}
static void stop_endpoint(void *cfg) {
    struct mesh_fixture *m = cfg;
    if (m->wake || m->pending == -1 || m->children) abort();
    if (m->parent) --m->parent->children;
    m->pending = -1;
}
static void release_configuration(void *cfg) {
#ifdef FIXTURE_RUNTIME
    struct runtime_fixture *r = cfg;
    if (r->scope && !r->drained) abort();
#endif
#ifndef SHORT_ENDPOINT
    if (*(uint32_t *)cfg == NX_ENDPOINT && ((struct mesh_fixture *)cfg)->pending != -1) abort();
#endif
    free(cfg);
}
static const nx_endpoint_v2 endpoint = {
#ifdef SHORT_ENDPOINT
    NX_ENDPOINT_ABI, offsetof(nx_endpoint_v2, status),
#else
    NX_ENDPOINT_ABI, sizeof(nx_endpoint_v2),
#endif
    network, failed, bind_worker, unbind_worker, send_ip, receive_batch, status,
    NX_ENDPOINT_LOGIN | NX_ENDPOINT_LOGOUT | NX_ENDPOINT_RECONNECT | NX_ENDPOINT_CANCEL |
    NX_ENDPOINT_PING | NX_ENDPOINT_SELECT_EXIT | NX_ENDPOINT_CLOSE_IDLE, command, stop_endpoint, derive, exits, submit_target
};

static int send_batch(void *cfg, uint32_t worker, uint64_t revision,
                      const nx_datagram_view *packets, size_t count) {
    if (!count) return 0;
    return send_ip(cfg, worker, revision, packets[0].data, packets[0].length);
}

static const nx_datagram_v1 datagram = {NX_DATAGRAM_ABI, sizeof(nx_datagram_v1), send_batch};

static int block_encode(void *session, nx_buffer *block, int final) {
    (void)session;
    if (nx_buffer_headroom(block) != 2 || nx_buffer_tailroom(block) != 1) return -1;
    if (nx_buffer_prepend(block, SIZE_MAX) || nx_buffer_append(block, SIZE_MAX)) return -1;
    if (!nx_buffer_prepend(block, 2) || !nx_buffer_append(block, 1)) return -1;
    if (!nx_buffer_consume(block, 2) || !nx_buffer_trim(block, 1)) return -1;
    if (final) return block->length ? -1 : NX_READY;
    uint8_t *data = nx_buffer_data(block);
    for (size_t i = 0; i < block->length; ++i) data[i] ^= 0xa5;
    return NX_READY;
}

static int encode_into(void *opaque, const uint8_t *input, size_t length, uint8_t *output,
                       size_t capacity, size_t *written, int final) {
    struct connection *session = opaque;
    if (capacity != length + 1 || length > NX_STREAM_BLOCK_BYTES || (final && length)) return -1;
    if (final) {
        output[0] = session->position;
        *written = 1;
        return NX_READY;
    }
    if (!length || !input || input == output) return -1;
    for (size_t i = 0; i < length; ++i) output[i] = input[i] ^ session->position++;
    *written = length;
    return NX_READY;
}

static void *named_config(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    if (role != NX_OUTBOUND || length < 4 || memcmp(options, "mode", 4)) return NULL;
    return configure(host, role, "client", 6);
}

static void *record_config(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    if (host->size < offsetof(nx_host_v1, record_abi) + sizeof(host->record_abi) ||
        host->record_abi != NX_RECORD_ABI) return NULL;
    return named_config(host, role, options, length);
}

static int record_header(void *opaque, const uint8_t *header, size_t *body, size_t *plain) {
    (void)opaque;
    *plain = ((size_t)header[0] << 16) | ((size_t)header[1] << 8) | header[2];
    *body = *plain + 1;
    return 0;
}

static int record_decode(void *opaque, const uint8_t *body, size_t length, uint8_t *plain, size_t size) {
    struct connection *session = opaque;
    if (length != size + 1 || body[0] != session->position++) return -1;
    if (size) memcpy(plain, body + 1, size);
    return 0;
}

static void *transport_open(const void *cfg, uint32_t role, const nx_destination *target, uint64_t deadline) {
    if (!deadline || deadline == UINT64_MAX || role != *(const uint32_t *)cfg ||
        (role == NX_INBOUND) != (target == NULL)) abort();
    if (target && target->network != NX_TCP && target->network != NX_UDP) abort();
    return open_session(cfg);
}

static void transport_interrupt(void *opaque) {
    struct connection *s = opaque;
    if (s->interrupted++) abort();
}

static void transport_destroy(void *opaque) {
#ifdef FIXTURE_WAIT_MS
    if (!((struct connection *)opaque)->interrupted) abort();
#endif
    free(opaque);
}

static int transport_step(void *opaque, nx_destination *d, uint8_t *buf,
                          size_t capacity, size_t received, size_t *count) {
    struct connection *s = opaque;
    if (s->role == NX_INBOUND && s->step == 2 && d->network == NX_TCP) {
        *count = 1; /* Force accumulation even for a coalesced write. */
        ++s->step;
        return NX_READ_PREFIX;
    }
    if (s->role == NX_INBOUND && s->step == 3 && d->network == NX_TCP) {
        if (!received || received > capacity || s->interrupted) abort();
        if (received < 3) {
            *count = capacity;
            return NX_READ_PREFIX;
        }
        for (size_t i = 0; i < received; ++i) buf[i] ^= 0xa5;
        *count = received;
        return NX_READY;
    }
    return handshake(opaque, d, buf, capacity, received, count);
}

static const nx_protocol_v3 *select_protocol(const char *name, size_t length) {
    static const nx_transport_v1 factory = {
        NX_TRANSPORT_ABI, sizeof(nx_transport_v1), transport_open, transport_destroy, transport_interrupt, NULL
    };
    static const nx_transport_v1 short_factory = {
        NX_TRANSPORT_ABI, offsetof(nx_transport_v1, accept_local), transport_open, free, NULL, NULL
    };
    static const nx_protocol_v3 transport = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS,
        .configure = configure, .release = release_configuration, .handshake = transport_step,
        .encode = transform, .decode = transform, .principal = principal, .result = result,
        .handshake_capacity = 7, .result_capacity = 1, .transport = &factory
    };
    static const nx_protocol_v3 invalid = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3), .capabilities = NX_INBOUND,
        .configure = configure, .release = release_configuration, .transport = &short_factory
    };
    if (length == 9 && !memcmp(name, "transport", 9)) return &transport;
    if (length == 5 && !memcmp(name, "short", 5)) return &invalid;
    static const nx_record_v1 records = {
        NX_RECORD_ABI, sizeof(nx_record_v1), 3, 262145, 262144, record_header, record_decode
    };
    static const nx_protocol_v3 receiver = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_OUTBOUND | NX_KDL_OPTIONS,
        .configure = record_config, .release = free, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 7, .records = &records,
    };
    if (length == 7 && !memcmp(name, "records", 7)) return &receiver;
    static const nx_stream_v1 block = {
        NX_STREAM_ABI, offsetof(nx_stream_v1, encode_into), 2, 1, block_encode, NULL
    };
    static const nx_stream_v1 direct = {NX_STREAM_ABI, sizeof(nx_stream_v1), 0, 1, NULL, encode_into};
    static const nx_protocol_v3 framed = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_OUTBOUND | NX_DATAGRAMS | NX_KDL_OPTIONS,
        .configure = named_config, .release = free, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 7, .stream = &direct,
    };
    if (length == 6 && !memcmp(name, "framed", 6)) return &framed;
    static const nx_protocol_v3 named = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_OUTBOUND | NX_DATAGRAMS | NX_KDL_OPTIONS,
        .configure = named_config, .release = free, .open = open_session, .close = free,
        .handshake = handshake, .decode = transform, .handshake_capacity = 7, .stream = &block,
    };
    return length == 5 && !memcmp(name, "block", 5) ? &named : NULL;
}

#ifdef FIXTURE_MESH_RUNTIME
static int mesh_event(void *user, uint32_t event, int64_t stream, uint64_t offset,
                      const uint8_t *data, size_t length, uint64_t code) {
    (void)user; (void)event; (void)stream; (void)offset; (void)data; (void)length; (void)code;
    return 0;
}
static void mesh_start(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct mesh_fixture *m = cfg;
    nx_socket_address addr = {.ip={.family=4,.bytes={127,0,0,1}},.port=4443};
    if (!m->quic || m->conn || m->parent) abort();
    m->conn = m->quic->create(scope, generation, &addr, &addr, 1000, mesh_event, m);
    if (!m->conn) abort();
}
static void mesh_changed(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct mesh_fixture *m = cfg;
    if (m->quic->state(scope, m->conn) != NX_QUIC_UNKNOWN) abort();
    m->conn = 0;
    mesh_start(cfg, scope, generation);
}
static void mesh_stop(void *cfg, nx_task_scope *scope) {
    struct mesh_fixture *m = cfg; if (!m->quic->close(scope, m->conn)) abort();
}
static void mesh_drained(void *cfg, nx_task_scope *scope) {
    struct mesh_fixture *m = cfg;
    if (m->quic->state(scope, m->conn) != NX_QUIC_UNKNOWN) abort();
}
static const nx_lifecycle_v1 lifecycle = {
    NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1), mesh_start, mesh_changed, mesh_stop, mesh_drained
};
#endif
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static const nx_protocol_v3 api = {
#ifdef BAD_ABI
        NX_PROTOCOL_ABI - 1,
#else
        NX_PROTOCOL_ABI,
#endif
        sizeof(nx_protocol_v3),
#ifdef IN_PLACE
        NX_DECODE_IN_PLACE |
#endif
#ifdef FIXTURE_MESH_RUNTIME
        NX_HOST_STREAM | NX_HOST_QUIC | NX_HOST_QUIC_SERVER |
#endif
        NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_ENDPOINT,
        configure, release_configuration, open_session, free, handshake, transform, transform, principal, result, &endpoint, 7, 1, NULL, &datagram, select_protocol,
#if defined(FIXTURE_RUNTIME) || defined(FIXTURE_MESH_RUNTIME)
        &lifecycle,
#else
        NULL,
#endif
        .service = NULL
    };
    return &api;
}
