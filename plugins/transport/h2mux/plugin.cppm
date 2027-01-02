module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.h2mux;
import std;
import plugin.sdk.sing_mux;
import plugin.h2mux.profile;
import plugin.h2mux.session;

namespace {
    using namespace nexus::h2mux;
    using namespace nexus::sing_mux;
    const nx_multiplex_transport_v1 transport{
        NX_MULTIPLEX_TRANSPORT_ABI, sizeof(nx_multiplex_transport_v1), &sessions, NX_DATAGRAMS | NX_SOCKS_ADDRESS,
        carrier, match, [](Byte const* bytes, std::size_t size) { return probe(2, bytes, size); },
        2, stream_flags, prepare,
    };
    constexpr nx_extension extensions[]{{NX_MULTIPLEX_TRANSPORT_EXTENSION, &transport}};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .release = release,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "h2mux",
    };
}

NX_PLUGIN_ENTRY(h2mux) { return &descriptor; }
