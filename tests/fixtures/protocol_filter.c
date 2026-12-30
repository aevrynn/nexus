#include <nexus/protocol_plugin.h>
#include <assert.h>
#include <string.h>

static int sign_record(void *context, const uint8_t *data, size_t length, uint8_t *tag) {
    (void)data;
    assert(length > 0);
    memset(tag, ++*(unsigned *)context, 4);
    return 0;
}

static int verify_record(void *context, const uint8_t *data, size_t length, const uint8_t *tag, int chain) {
    (void)data;
    assert(length > 0 && chain);
    return tag[0] != ++*(unsigned *)context;
}

int main(void) {
    const nx_protocol_v3 *api = nexus_protocol();
    assert(api->capabilities & NX_FILTER_CODEC);
    assert(nx_filter_valid(api->filter));
    nx_filter_v1 truncated = *api->filter;
    truncated.size = offsetof(nx_filter_v1, shadowtls);
    assert(!nx_filter_valid(&truncated));
    if (api->filter->snell) {
        truncated.size = offsetof(nx_filter_v1, prepare_snell);
        assert(nx_filter_valid(&truncated) && !nx_snell_planner(&truncated));
        nx_snell_prepare prepare = nx_snell_planner(api->filter);
        assert(prepare);
        nx_snell_options o = {.version = NX_SNELL_PLAN_ABI, .size = sizeof(o),
            .direction = NX_INBOUND, .wire_version = 5, .psk_file = "psk", .replay_seconds = 60};
        nx_snell_plan plan = {.version = NX_SNELL_PLAN_ABI, .size = sizeof(plan)};
        assert(!prepare(&o, &plan) && plan.replay_capacity == 262144 && plan.ping_capacity == 65536);
        assert(nx_snell_plan_valid(&o, &plan));
        nx_snell_plan bad = plan;
        bad.ping_capacity = 0;
        assert(!nx_snell_plan_valid(&o, &bad));
        bad.ping_capacity = bad.replay_capacity + 1;
        assert(!nx_snell_plan_valid(&o, &bad));
        bad = plan;
        bad.replay_capacity = UINT32_MAX;
        assert(!nx_snell_plan_valid(&o, &bad));
        o.has_capacity = 1;
        assert(!nx_snell_plan_valid(&o, &plan));
        assert(!prepare(&o, &plan) && !plan.replay_capacity && !plan.ping_capacity);
        assert(nx_snell_plan_valid(&o, &plan));
        o.capacity = 16;
        assert(!prepare(&o, &plan) && plan.replay_capacity == 16 && plan.ping_capacity == 16);
        assert(nx_snell_plan_valid(&o, &plan));
        o.capacity = 15;
        assert(prepare(&o, &plan) && plan.replay_capacity == 16);
        o.capacity = 256;
        o.user_count = 1;
        assert(prepare(&o, &plan));
        nx_snell_user user = {"test", "key"};
        o.users = &user;
        assert(!prepare(&o, &plan) && plan.ping_capacity == 64);
        o.user_file = "key";
        assert(prepare(&o, &plan));
        o = (nx_snell_options){.version = NX_SNELL_PLAN_ABI, .size = sizeof(o),
            .direction = NX_OUTBOUND, .wire_version = 4, .psk_file = "psk", .host = "localhost",
            .port = 443, .timeout_ms = 1000, .obfs = NX_SNELL_OBFS_HTTP, .obfs_uri = "/"};
        assert(!prepare(&o, &plan));
        assert(!plan.stream.idle_limit && !plan.stream.idle_ms);
        assert(nx_stream_carrier(0, 0) == NX_DIAL_PHYSICAL);
        assert(nx_stream_carrier(0, 1) == NX_DIAL_FAST_OPEN);
        assert(nx_stream_carrier(1, 1) == NX_DIAL_LAYERED);
        o.fast_open = o.reuse = 1;
        assert(!prepare(&o, &plan) && nx_snell_plan_valid(&o, &plan));
        assert(plan.stream.idle_limit == 10 && plan.stream.idle_ms == 180000);
        bad = plan;
        bad.size = offsetof(nx_snell_plan, stream);
        assert(!nx_snell_plan_valid(&o, &bad));
        bad = plan;
        bad.stream.idle_limit = 0;
        assert(!nx_snell_plan_valid(&o, &bad));
        bad = plan;
        bad.stream.idle_ms = 0;
        assert(!nx_snell_plan_valid(&o, &bad));
        o.obfs = NX_SNELL_OBFS_TLS;
        assert(prepare(&o, &plan));
        o.obfs_uri = NULL;
        o.wire_version = 6;
        o.framing = NX_SNELL_RAW;
        assert(prepare(&o, &plan));
        o.obfs = NX_SNELL_OBFS_NONE;
        assert(!prepare(&o, &plan) && plan.framing == NX_SNELL_RAW);
        assert(nx_snell_plan_valid(&o, &plan));
        bad = plan;
        ++bad.size;
        assert(nx_snell_plan_valid(&o, &bad));
        bad.size = offsetof(nx_snell_plan, ping_capacity);
        assert(!nx_snell_plan_valid(&o, &bad));
        --o.size;
        assert(prepare(&o, &plan));
        ++o.size;
        --plan.size;
        assert(prepare(&o, &plan));
        const nx_snell_wire_v1 *wire = nx_snell_wire(api->filter);
        assert(wire && !nx_snell_wire(&truncated));
        nx_snell_wire_v1 short_wire = *wire;
        nx_filter_v1 copy = *api->filter;
        copy.snell_wire = &short_wire;
        ++copy.size;
        ++short_wire.size;
        assert(nx_snell_planner(&copy) && nx_snell_wire(&copy) == &short_wire);
        short_wire.size = offsetof(nx_snell_wire_v1, write_reply);
        assert(!nx_snell_wire(&copy));
        uint8_t bytes[520];
        const uint8_t id[] = {7, 0, 9}, name[] = {'a', '.', 'b'};
        nx_snell_request request = {id, name, 3, 3, 443, 5}, decoded = {0};
        size_t used = 42, consumed = 43;
        assert(wire->write_request(&request, bytes, 11, &used) == NX_FILTER_LENGTH && used == 42);
        assert(!wire->write_request(&request, bytes, sizeof(bytes), &used) && used == 12);
        const uint8_t expected[] = {1,5,3,7,0,9,3,'a','.','b',1,187};
        assert(!memcmp(expected, bytes, used));
        for (size_t i = 0; i < used; ++i)
            assert(wire->read_request(bytes, i, &decoded, &consumed) == NX_SNELL_MORE && consumed == 43);
        bytes[used] = 123;
        assert(!wire->read_request(bytes, used+1, &decoded, &consumed) && consumed == used);
        assert(decoded.client_id == bytes+3 && decoded.host == bytes+7 && decoded.port == 443);
        bytes[10] = bytes[11] = 0;
        assert(wire->read_request(bytes, used, &decoded, &consumed) == NX_SNELL_INVALID);
        bytes[0] = 2;
        assert(wire->read_request(bytes, used, &decoded, &consumed) == NX_FILTER_VERSION);
        request.command = 6;
        assert(!wire->write_request(&request, bytes, 6, &used) && used == 6);
        assert(!wire->read_request(bytes, used, &decoded, &consumed) && !decoded.host && !decoded.port);
        uint8_t addr[255] = {127,0,0,1};
        nx_snell_packet p = {addr, id, 4, sizeof(id), 53, 4}, packet = {0};
        for (int reply = 0; reply <= 1; ++reply) {
            assert(!wire->write_packet(&p, !reply, bytes, sizeof(bytes), &used));
            size_t prefix = reply ? 7 : 9;
            assert(used == prefix + sizeof(id));
            for (size_t i = 0; i < prefix; ++i)
                assert(wire->read_packet(bytes, i, !reply, &packet) < 0);
            assert(!wire->read_packet(bytes, prefix, !reply, &packet) && !packet.payload_size);
            assert(!wire->read_packet(bytes, used, !reply, &packet));
            assert(packet.address == bytes + prefix - 6 && packet.payload == bytes + prefix);
            assert(packet.port == 53 && packet.family == 4 && !memcmp(packet.payload, id, sizeof(id)));
            assert(wire->write_packet(&p, !reply, bytes, used-1, &used) == NX_FILTER_LENGTH);
        }
        p.family = 0;
        p.address_size = sizeof(addr);
        assert(wire->write_packet(&p, 0, bytes, sizeof(bytes), &used) == NX_SNELL_INVALID);
        assert(!wire->write_packet(&p, 1, bytes, sizeof(bytes), &used));
        assert(!wire->read_packet(bytes, used, 1, &packet) && packet.address_size == 255);
        p.payload_size = SIZE_MAX;
        assert(wire->write_packet(&p, 1, bytes, sizeof(bytes), &used) == NX_FILTER_LENGTH);
        const uint8_t *body;
        uint8_t kind, code;
        size_t length;
        for (int error = 0; error <= 1; ++error) {
            assert(!wire->write_reply(error ? 2 : 0, error ? 7 : 0, id, sizeof(id), bytes, sizeof(bytes), &used));
            assert(!wire->read_reply(bytes, used, &kind, &code, &body, &length));
            assert(kind == 2*error && code == 7*error && length == sizeof(id));
            assert(body == bytes + (error ? 3 : 1) && !memcmp(body, id, length));
            assert(wire->write_reply(kind, code, id, sizeof(id), bytes, used-1, &used) == NX_FILTER_LENGTH);
        }
        assert(wire->read_reply(bytes, used-1, &kind, &code, &body, &length) == NX_FILTER_LENGTH);
        assert(wire->write_reply(2, 1, id, 256, bytes, sizeof(bytes), &used) == NX_FILTER_LENGTH);
        assert(!wire->write_reply(0, 0, NULL, 0, bytes, sizeof(bytes), &used) && used == 1);
        assert(!wire->read_reply(bytes, used, &kind, &code, &body, &length) && !length);
        const nx_snell_filter *f = api->filter->snell;
        nx_snell_state tx = {0}, rx = {0};
        uint8_t header[7];
        assert(!f->write(&tx, NX_SNELL_SHAPED, header, 8, 24));
        assert(!f->read(&rx, NX_SNELL_SHAPED, header));
        assert(rx.body_size == 48 && rx.sequence == tx.sequence);
        assert(f->finish(&rx, 47) == NX_FILTER_LENGTH);
        assert(!f->finish(&rx, 48));
        assert(!f->write(&tx, NX_SNELL_SHAPED, header, 0, 0));
        assert(!f->read(&rx, NX_SNELL_SHAPED, header));
        assert(!f->resume(&rx) && !f->resume(&tx));
    } else {
        const nx_shadowtls_filter *f = api->filter->shadowtls;
        unsigned written = 0, read = 0;
        uint8_t data[16385] = {0}, output[16403];
        assert(f->write(&written, sign_record, data, sizeof(data), output, sizeof(output)-1) == NX_FILTER_LENGTH);
        assert(!f->write(&written, sign_record, data, sizeof(data), output, sizeof(output)));
        assert(written == 2);
        assert(!f->read(&read, NULL, verify_record, output, 16393, 0));
        assert(!f->read(&read, NULL, verify_record, output+16393, 10, 0));
        assert(f->read(&read, NULL, verify_record, output, 16393, 0) == NX_FILTER_AUTH);
    }
}
