#include <assert.h>
#include <nexus/protocol_plugin.h>
#include <string.h>

static void frames(const nx_mux_v1 *codec) {
    const nx_mux_frames_v1 *f = codec->frames;
    assert(f && !codec->requests && f->header_bytes == 7 && f->max_payload == 65535);
    nx_mux_v1 truncated = *codec;
    nx_mux_frames_v1 short_frames = *f;
    truncated.frames = &short_frames;
    short_frames.size = offsetof(nx_mux_frames_v1, release);
    assert(!nx_mux_valid(&truncated));
    nx_mux_state s = {0};
    assert(f->admit(&s, 1, 0) == NX_READY && s.highest == 1 && s.active == 1);
    assert(f->admit(&s, 1, 0) == NX_MUX_FULL && s.highest == 1);
    assert(f->release(&s) == NX_READY && f->release(&s) == NX_MUX_INVALID);
    assert(f->admit(&s, 0, 1) == NX_MUX_DUPLICATE);
    assert(f->admit(&s, 0, UINT32_MAX) == NX_READY && f->admit(&s, 0, 0) == NX_MUX_EXHAUSTED);
    s.closed = 1;
    assert(f->admit(&s, 0, 0) == NX_MUX_CLOSED && f->release(&s) == NX_READY && !s.active);

    static uint8_t input[131072], output[131072 + 3*7];
    memset(input, 123, sizeof(input));
    size_t written = 0;
    assert(f->pack(42, input, sizeof(input), output, sizeof(output)-1, &written) == NX_MUX_INVALID);
    assert(!written && !output[0]);
    assert(f->pack(42, input, sizeof(input), output, sizeof(output), &written) == NX_READY);
    assert(written == sizeof(output));
    size_t pos = 0;
    for (unsigned i = 0; i < 3; ++i) {
        nx_mux_frame frame;
        assert(f->read(output + pos, 6, &frame) == NX_READ);
        assert(f->read(output + pos, written - pos, &frame) == NX_READY);
        assert(frame.command == 2 && frame.stream == 42 && frame.length == (i == 2 ? 2 : UINT16_MAX));
        pos += 7;
        assert(!memcmp(input, output + pos, frame.length));
        pos += frame.length;
    }
    assert(pos == written);
    const nx_mux_frame fin = {42, 0, 3};
    assert(f->write(&fin, output, 6) == NX_MUX_INVALID);
    assert(f->write(&fin, output, 7) == NX_READY && output[0] == 3 && output[4] == 42 && !output[6]);
}

static void requests(const nx_mux_v1 *codec) {
    const nx_mux_requests_v1 *r = codec->requests;
    assert(r && !codec->frames && r->max_header == 533 && r->key_bytes == 16);
    nx_mux_v1 truncated = *codec;
    nx_mux_requests_v1 short_requests = *r;
    truncated.requests = &short_requests;
    short_requests.size = offsetof(nx_mux_requests_v1, write);
    assert(!nx_mux_valid(&truncated));
    uint8_t input[534] = {0}, key[16] = {5}, addr[255];
    memset(addr, 'a', sizeof(addr));
    nx_mux_request src = {key, addr, sizeof(addr), 443, 0, NX_MUX_TCP | NX_MUX_VISION}, dst;
    size_t n = 0, used = 0;
    assert(r->write(&src, input, 295, &n) == NX_MUX_INVALID && !n);
    assert(r->write(&src, input, sizeof(input), &n) == NX_READY && n == 296);
    for (size_t i = 0; i < n; ++i) assert(r->read(input, i, src.flags, &dst, &used) == NX_READ);
    assert(r->read(input, n, NX_MUX_TCP, &dst, &used) == NX_MUX_UNSUPPORTED);
    assert(r->read(input, n + 1, src.flags, &dst, &used) == NX_READY && used == n);
    assert(dst.key == input+1 && dst.address == input+n-sizeof(addr) && dst.length == sizeof(addr));
    assert(dst.port == 443 && dst.flags == src.flags && !memcmp(dst.key, key, sizeof(key)));
    src = (nx_mux_request){.key = key, .flags = NX_MUX_OPEN};
    assert(r->write(&src, input, sizeof(input), &n) == NX_READY && n == 19);
    assert(r->read(input, n, NX_MUX_OPEN | NX_MUX_VISION, &dst, &used) == NX_MUX_UNSUPPORTED);
    assert(r->read(input, n, NX_MUX_OPEN | NX_MUX_VISION | NX_MUX_ALLOW_PLAIN, &dst, &used) == NX_READY);
    assert(dst.flags == NX_MUX_OPEN && !dst.address && !dst.length && used == n);
    input[18] = 4;
    assert(r->read(input, n, NX_MUX_OPEN, &dst, &used) == NX_MUX_UNSUPPORTED);
}

int main(void) {
    const nx_protocol_v3 *api = nexus_protocol();
    assert(api && api->version == NX_PROTOCOL_ABI && (api->capabilities & NX_MUX_CODEC));
    assert(nx_protocol_v3_has(api, offsetof(nx_protocol_v3, mux), sizeof(api->mux)));
    assert(nx_mux_valid(api->mux));
    nx_mux_v1 short_table = *api->mux;
    short_table.size = offsetof(nx_mux_v1, requests);
    assert(!nx_mux_valid(&short_table));
    if (!strcmp(api->mux->name, "anytls")) frames(api->mux);
    else { assert(!strcmp(api->mux->name, "vless")); requests(api->mux); }
    return 0;
}
