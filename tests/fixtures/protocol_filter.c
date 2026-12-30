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
