#include <nexus/protocol_plugin.h>
#include <assert.h>
#include <string.h>

int main(void) {
    const nx_protocol_v3 *api = nexus_protocol();
    assert(nx_request_transport_valid(api, NX_INBOUND));
    assert(nx_request_transport_valid(api, NX_OUTBOUND));
    assert(!nx_request_transport_valid(api, NX_ENDPOINT));
    nx_protocol_v3 truncated = *api;
    truncated.size = offsetof(nx_protocol_v3, transport);
    assert(!nx_request_transport_valid(&truncated, NX_INBOUND));
    truncated = *api;
    truncated.handshake = NULL;
    assert(!nx_request_transport_valid(&truncated, NX_OUTBOUND));
    nx_transport_v1 short_table = *api->transport;
    truncated = *api;
    truncated.transport = &short_table;
    --short_table.size;
    assert(!nx_request_transport_valid(&truncated, NX_OUTBOUND));

    const nx_transport_v1 *t = api->transport;
    uint8_t key[56], wire[4096], reference[320];
    memset(key, 'a', sizeof(key));
    nx_request_exchange x = {0};
    nx_request_open_v1 cfg = {NX_REQUEST_OPEN_ABI, sizeof(cfg), &x};
    nx_destination d = {.network = NX_TCP, .family = 4, .length = 4, .port = 443};
    assert(!t->open(&cfg, NX_OUTBOUND, &d, 1));
    assert(!t->open(&cfg, NX_INBOUND, &d, 1));
    assert(!t->open(&cfg, NX_INBOUND, NULL, 0));
    --cfg.size;
    assert(!t->open(&cfg, NX_INBOUND, NULL, 1));
    ++cfg.size;
    for (uint8_t network = NX_TCP; network <= NX_UDP; ++network) {
        for (unsigned i = 0; i < 3; ++i) {
            d.network = network;
            d.family = i == 0 ? 4 : i == 1 ? 6 : 0;
            d.length = i == 0 ? 4 : i == 1 ? 16 : 255;
            d.port = network == NX_TCP ? 443 : 0;
            memset(d.host, 'x', d.length);
            x.key = key;
            x.key_size = sizeof(key);
            void *state = t->open(&cfg, NX_OUTBOUND, &d, 1);
            assert(state);
            size_t n, used;
            assert(api->handshake(state, &d, wire, sizeof(wire), 0, &n) == NX_WRITE);
            assert(!api->request->write(key, &d, reference, sizeof(reference), &used));
            assert(n == used && !memcmp(wire, reference, used));
            assert(api->handshake(state, &d, wire, sizeof(wire), 0, &n) == NX_READY && !n);
            assert(api->handshake(state, &d, wire, sizeof(wire), 0, &n) < 0);
            t->destroy(state);
            assert(!x.key && !x.phase);
            nx_destination dest = {0};
            state = t->open(&cfg, NX_INBOUND, NULL, 1);
            assert(state);
            for (size_t j = 0; j < used; ++j)
                assert(api->handshake(state, &dest, wire, sizeof(wire), j, &n) == NX_READ_PREFIX && n == sizeof(wire));
            wire[used] = 42;
            assert(api->handshake(state, &dest, wire, sizeof(wire), used+1, &n) == NX_READY && !n);
            assert(x.consumed == used && !x.key_offset && wire[used] == 42 && !memcmp(wire, reference, used));
            assert(dest.network == network && dest.port == d.port && dest.family == d.family &&
                   dest.length == d.length && !memcmp(dest.host, d.host, d.length));
            t->destroy(state);
        }
    }
    void *state = t->open(&cfg, NX_INBOUND, NULL, 1);
    size_t n;
    assert(state);
    t->interrupt(state);
    assert(api->handshake(state, &d, wire, sizeof(wire), 0, &n) < 0);
    t->destroy(state);
}
