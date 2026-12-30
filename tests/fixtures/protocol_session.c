#include <assert.h>
#include <nexus/protocol_plugin.h>
#include <string.h>
int main(void) {
    const nx_protocol_v3 *p = nexus_protocol();
    assert(p && p->version == NX_PROTOCOL_ABI && (p->capabilities & NX_SESSION_CODEC));
    const nx_session_v1 *codec = p->session_codec;
    assert(nx_session_valid(codec));
    nx_session_v1 short_table = *codec;
    short_table.size = offsetof(nx_session_v1, read_packet);
    assert(!nx_session_valid(&short_table));
    uint8_t out[512] = {0}, salt[32] = {1}, dst[259] = {3, 255}, pad[1] = {1};
    nx_session_fields fields = {0};
    assert(!codec->write_request(out, 262, dst, 259, pad, 1, NULL, 0));
    assert(!codec->read_request(out, 262, &fields));
    assert(fields.address_size == 259 && fields.payload_offset == 262);
    assert(codec->read_request(out, 261, &fields) == NX_SESSION_PADDING);
    assert(codec->write_fixed(out, 42, 1, 30, 12, salt, 32) == NX_SESSION_LENGTH);
    assert(!codec->write_fixed(out, 43, 1, 30, 12, salt, 32));
    size_t offset = 0;
    uint16_t length = 0;
    uint64_t time = 0;
    assert(!codec->read_fixed(out, 43, 1, 60, 32, &time, &length, &offset));
    assert(time == 30 && length == 12 && offset == 9 && !memcmp(salt, out + offset, 32));
    assert(codec->read_fixed(out, 43, 1, 61, 32, &time, &length, &offset) == NX_SESSION_TIME);
    uint8_t header[16], client[8] = {2};
    assert(!codec->write_packet(header, out, 279, salt, UINT64_MAX, 42, client, dst, 259, pad, 1));
    assert(!codec->read_packet(header, out, 281, 42, client, &fields));
    assert(fields.address_size == 259 && fields.address_offset == 20 && fields.payload_offset == 279);
    assert(fields.packet_id == UINT64_MAX && fields.timestamp == 42);
    assert(codec->read_packet(header, out, 278, 42, client, &fields) == NX_SESSION_ADDRESS);
    assert(codec->read_packet(header, out, 281, 42, salt, &fields) == NX_SESSION_BINDING);
    assert(codec->read_packet(header, out, 281, 42, NULL, &fields) == NX_SESSION_TYPE);
    return 0;
}
