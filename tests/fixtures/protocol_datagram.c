#include <nexus/protocol_datagram.h>
#include <assert.h>

int main(void) {
    const uint8_t frames[] = {2,1,'a',1,187,0,1,42, 0,127,0,0,1,0,53,0,0};
    nx_uot_view v = {0};
    assert(nx_uot_read(NULL, 0, &v) == 0);
    for (size_t n = 0; n < 8; ++n)
        assert(!nx_uot_read(frames, n, &v) && !v.address);
    assert(nx_uot_read(frames, sizeof(frames), &v) == 8);
    assert(v.address == frames+2 && v.payload == frames+7 && v.port == 443 && !v.family);
    uint8_t output[sizeof(frames)] = {0};
    assert(!nx_uot_write(&v, output, 7) && !output[0]);
    assert(nx_uot_write(&v, output, 8) == 8);
    assert(nx_uot_read(frames+8, 9, &v) == 9 && v.family == 4 && v.port == 53 && !v.payload_size);
    assert(nx_uot_write(&v, output+8, 9) == 9 && !memcmp(output, frames, sizeof(frames)));
    assert(nx_uot_read((uint8_t[]){2,0}, 2, &v) < 0 && v.port == 53);
    assert(nx_uot_read((uint8_t[]){3}, 1, &v) < 0);
    v.payload_size = SIZE_MAX;
    assert(!nx_uot_size(&v));
    v.payload_size = 0;
    v.address_size = 16;
    assert(!nx_uot_size(&v));
    v.family = 6;
    assert(nx_uot_size(&v) == 21);
}
