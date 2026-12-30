/* Accepted sockets remain in the worker registry until close or reset. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>

struct worker {
    const nx_runtime_v1 *rt;
    nx_task_scope *scope;
    uint64_t generation;
    unsigned live, parked;
    int stopped;
};
struct request {
    struct worker *worker;
    nx_block_lease block;
    uint64_t stream;
};

static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    (void)options;
    (void)length;
    if (role != NX_INBOUND || !host->runtime || !nx_tcp_has_reuse(host->runtime->tcp) || !host->runtime->pool) return NULL;
    struct worker *w = calloc(1, sizeof(*w));
    if (w) w->rt = host->runtime;
    return w;
}

static void start(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct worker *w = cfg;
    if (w->scope) abort();
    w->scope = scope;
    w->generation = generation;
}
static void changed(void *cfg, nx_task_scope *scope, uint64_t generation) {
    struct worker *w = cfg;
    if (scope != w->scope || generation <= w->generation) abort();
    w->generation = generation;
}
static void stop(void *cfg, nx_task_scope *scope) {
    struct worker *w = cfg;
    if (scope != w->scope || w->stopped++) abort();
}
static void drained(void *cfg, nx_task_scope *scope) {
    struct worker *w = cfg;
    if (!w->stopped || scope != w->scope || w->live || w->parked) abort();
}

static void finish(struct request *r) {
    struct worker *w = r->worker;
    if (!w->rt->pool->release(w->scope, &r->block.lease, 1)) abort();
    w->rt->tcp->close(w->scope, r->stream);
    --w->live;
    free(r);
}

static void sent(void *user, uint64_t task, uint64_t gen, int status, uint64_t stream, size_t n) {
    struct request *r = user;
    if (!task || r->stream != stream || (!status && (gen != r->worker->generation || n != 1))) abort();
    finish(r);
}

static void retire(void *user, uint64_t ticket) {
    struct worker *w = user;
    nx_scope_stats_v1 snapshot;
    if (!ticket || !w->parked || w->rt->snapshot(w->scope, &snapshot)) abort();
    --w->parked;
}

static void received(void *user, uint64_t task, uint64_t gen, int status, uint64_t stream, size_t n) {
    struct request *r = user;
    struct worker *w = r->worker;
    if (!task || stream != r->stream) abort();
    if (status || !n) { finish(r); return; }
    if (gen != w->generation || n != 1) abort();
    nx_buffer *b = &r->block.buffer;
    b->length = n;
    uint8_t input = b->base[b->offset];
    if (input == 'D' || input == 'E' || input == 'N') {
        uint64_t ticket = w->rt->tcp->park(w->scope, gen, stream, input == 'E' ? 1 : 60000, retire, w);
        if (!ticket) abort();
        ++w->parked;
        if (input == 'D' && (!w->rt->tcp->discard(w->scope, gen, ticket) ||
            w->rt->tcp->discard(w->scope, gen, ticket) || w->rt->tcp->resume(w->scope, gen, ticket))) abort();
        finish(r);
        return;
    }
    uint64_t ticket = w->rt->tcp->park(w->scope, gen, stream, 10000, retire, w);
    if (!ticket) abort();
    ++w->parked;
    stream = w->rt->tcp->resume(w->scope, gen, ticket);
    if (!stream || stream == r->stream || !w->parked) abort();
    --w->parked;
    r->stream = stream;
    b->base[b->offset] ^= (uint8_t)gen;
    if (!w->rt->tcp->write(w->scope, gen, stream, &r->block, 1, 3000, sent, r)) abort();
}

static int accepted(void *cfg, nx_task_scope *scope, uint64_t gen, uint64_t stream) {
    struct worker *w = cfg;
    if (scope != w->scope || gen != w->generation || !stream || w->stopped) abort();
    struct request *r = calloc(1, sizeof(*r));
    size_t size = 1;
    if (!r || !w->rt->pool->borrow(scope, &size, &r->block, 1)) abort();
    r->block.buffer.offset = r->block.buffer.capacity - 1;
    if (w->rt->tcp->park(scope, gen, stream, 10000, NULL, NULL)) abort();
    r->worker = w;
    r->stream = stream;
    ++w->live;
    if (!w->rt->tcp->read(scope, gen, stream, &r->block, 1, 3000, received, r)) abort();
    return NX_READY;
}

NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static const nx_lifecycle_v1 life = {NX_RUNTIME_ABI, sizeof(life), start, changed, stop, drained};
    static const nx_transport_v1 factory = {
        .version = NX_TRANSPORT_ABI, .size = sizeof(factory), .accept_local = accepted
    };
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(api), .capabilities = NX_INBOUND | NX_LOCAL_SERVICE,
        .configure = configure, .release = free, .lifecycle = &life, .transport = &factory
    };
    return &api;
}
