module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux;
import std;
import plugin.smux.config;
import plugin.smux.session;
import plugin.smux.wire;

namespace {
    using namespace nexus::smux;
    const nx_multiplex_transport_v1 transport{
        NX_MULTIPLEX_TRANSPORT_ABI, sizeof(nx_multiplex_transport_v1), &sessions, NX_DATAGRAMS | NX_SOCKS_ADDRESS,
        carrier, match, probe, 2, stream_flags,
    };
    constexpr nx_extension extensions[]{{NX_MULTIPLEX_TRANSPORT_EXTENSION, &transport}};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .release = release,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "smux",
    };
}

NX_PLUGIN_ENTRY(smux) { return &descriptor; }
