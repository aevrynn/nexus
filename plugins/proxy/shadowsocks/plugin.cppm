module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_listener.h>
#include <nexus/protocol_packet_stream.h>
export module plugin.shadowsocks;
import std;
import plugin.shadowsocks.client;
import plugin.shadowsocks.listener;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.records;
import plugin.shadowsocks.wire;
import plugin.sdk.uot_preface;

NX_PLUGIN_ENTRY(shadowsocks) {
    using namespace ss2022;
    static constexpr nx_keyed_v2 keyed{
        .version = NX_KEYED_ABI,
        .size = sizeof(nx_keyed_v2),
        .first_record = initial_record,
        .packets = &packets,
        .modes = NX_PACKET_STREAM | NX_PACKET_NATIVE | NX_PACKET_BY_FAMILY,
        .max_keys = max_identities + 1,
        .configure = configure
    };
    static constexpr nx_listener_v1 listener{
        .version = NX_LISTENER_ABI,
        .size = sizeof(nx_listener_v1),
        .key_bytes = key_bytes,
        .users = install_users,
        .token = token,
        .packets = &packet_listener
    };
    static constexpr nx_extension extensions[]{
        {NX_KEYED_EXTENSION, &keyed},
        {NX_LISTENER_EXTENSION, &listener},
        {NX_PACKET_PREFACE_EXTENSION, &nexus::uot::preface}
    };
    static constexpr nx_protocol_v4 api{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS,
        .release = release,
        .handshake = handshake,
        .principal = principal,
        .handshake_capacity = 32 + 16 * max_identities + fixed_size + tag_size + max_address + 2 + max_padding,
        .handshake_limit = max_body + tag_size,
        .stream = &stream,
        .records = &records,
        .transport = &transport,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "shadowsocks"
    };
    return &api;
}
