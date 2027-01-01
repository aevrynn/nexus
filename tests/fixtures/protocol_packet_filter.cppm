// A third-party native packet filter with UoT addressing, an explicit CRLF
// and two non-payload bytes. No built-in protocol knowledge is required.
module;
#include <nexus/protocol_keyed.h>
export module fixture.packet_filter;
import std;

namespace fixture {
    using Byte = std::uint8_t;
    struct Profile {
        mutable std::atomic<unsigned> live = 0;
        ~Profile() { if (live) std::abort(); }
    };
    struct Association {
        Profile const& owner;
        Byte sequence = 0;
        explicit Association(Profile const& profile) noexcept : owner(profile) { ++owner.live; }
        ~Association() { --owner.live; }
    };

    auto configure(nx_key_services_v1 const* services, std::uint32_t role, std::uint32_t mode,
                   nx_options_v1 const* options, void* resource, nx_key_view const* keys, std::size_t count) noexcept -> void* {
        constexpr std::string_view expected = "fixture-key";
        if (!nx_key_services_base_valid(services) || role != NX_OUTBOUND || mode != NX_PACKET_NATIVE ||
            !nx_options_valid(options) || options->passwords || resource || options->count != 1 ||
            count != 1 || !keys || !keys->data || keys->size != expected.size() ||
            !services->equal(keys->data, reinterpret_cast<Byte const*>(expected.data()), expected.size())) return nullptr;
        auto const& node = *options->nodes;
        if (node.name.data || node.tag.data || node.argument_count != 1 || !node.arguments ||
            node.property_count || node.child_count) return nullptr;
        auto const& arg = *node.arguments;
        if (arg.kind != NX_OPTION_STRING || arg.tag.data || arg.file != NX_OPTION_NO_FILE || !arg.text.data ||
            std::string_view{arg.text.data, arg.text.size} != "client") return nullptr;
        return new Profile;
    }
    auto open(void const* config) noexcept -> void* {
        return new Association(*static_cast<Profile const*>(config));
    }
    auto destroy(void* state) noexcept -> void { delete static_cast<Association*>(state); }

    auto encode(void* state, Byte const* frame, std::size_t size, nx_buffer* wire) noexcept -> int {
        auto& session = *static_cast<Association*>(state);
        if (!nx_buffer_valid(wire) || wire->offset || wire->length || size < 11 ||
            wire->capacity != std::min<std::size_t>(65535, size + 3) ||
            frame[0] != 0 || frame[9] != '\r' || frame[10] != '\n') std::abort();
        if (wire->capacity < size + 3) return -1;
        if (size == 12 && frame[11] == '!') return -1;
        if (size == 12 && frame[11] == 'X') {
            wire->length = wire->capacity + 1;
            return NX_READY;
        }
        wire->offset = 1;
        auto* output = nx_buffer_append(wire, size + 2);
        output[0] = 'Q';
        output[1] = ++session.sequence;
        std::memcpy(output + 2, frame, size);
        return NX_READY;
    }
    auto decode(void* state, nx_buffer* wire) noexcept -> int {
        auto* input = nx_buffer_data(wire);
        if (!input || !wire->length) return NX_PACKET_DROP;
        if (input[0] == '!') std::abort(); // Must be rejected by source address before decode.
        if (input[0] == 'X') {
            wire->offset = wire->capacity + 1;
            return NX_READY;
        }
        auto& session = *static_cast<Association*>(state);
        if (wire->length < 2 || input[0] != 'R' || input[1] != session.sequence) return NX_PACKET_DROP;
        return nx_buffer_consume(wire, 2) ? NX_READY : -1;
    }

    constexpr nx_packet_filter_v1 packets{
        NX_PACKET_FILTER_ABI, sizeof(nx_packet_filter_v1), NX_TRAILING_CRLF, 3, open, destroy, encode, decode,
    };
    constexpr nx_keyed_v2 filter{
        .version = NX_KEYED_ABI, .size = sizeof(nx_keyed_v2),
        .packets = &packets, .modes = NX_PACKET_NATIVE, .max_keys = 1, .configure = configure,
    };
    constexpr nx_extension extensions[] = {{NX_KEYED_EXTENSION, &filter}};
    constexpr nx_transport_v1 stream{
        .version = NX_TRANSPORT_ABI, .size = sizeof(nx_transport_v1),
        .open = [](void const* cfg, std::uint32_t, nx_destination const* destination, std::uint64_t) -> void* {
            if (!destination || destination->network != NX_TCP) std::abort();
            return open(cfg);
        },
        .destroy = destroy,
    };
    constexpr nx_protocol_v4 api{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_OUTBOUND | NX_DATAGRAMS,
        .release = [](void* cfg) { delete static_cast<Profile*>(cfg); },
        .handshake = [](void*, nx_destination*, Byte*, std::size_t, std::size_t, std::size_t*) { return NX_READY; },
        .transport = &stream, .extensions = extensions, .extension_count = std::size(extensions),
        .name = "test-packet-filter",
    };
}

NX_PLUGIN_ENTRY(packet_filter) { return &fixture::api; }
