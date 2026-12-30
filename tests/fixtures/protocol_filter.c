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
        o.has_capacity = 1;
        assert(!prepare(&o, &plan) && !plan.replay_capacity && !plan.ping_capacity);
        o.capacity = 16;
        assert(!prepare(&o, &plan) && plan.replay_capacity == 16 && plan.ping_capacity == 16);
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
        o.obfs = NX_SNELL_OBFS_TLS;
        assert(prepare(&o, &plan));
        o.obfs_uri = NULL;
        o.wire_version = 6;
        o.framing = NX_SNELL_RAW;
        assert(prepare(&o, &plan));
        o.obfs = NX_SNELL_OBFS_NONE;
        assert(!prepare(&o, &plan) && plan.framing == NX_SNELL_RAW);
        --o.size;
        assert(prepare(&o, &plan));
        ++o.size;
        --plan.size;
        assert(prepare(&o, &plan));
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
