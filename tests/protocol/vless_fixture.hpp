#pragma once
#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_packet_stream.h"

extern "C" auto nx_builtin_vless() -> nx_protocol_v4 const*;

namespace vless_fixture {
    using namespace nexus::vless;

    inline constexpr UserId user{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    inline constexpr std::string_view uuid_text = "00010203-0405-0607-0809-0A0B0C0D0E0f";

    inline auto string(std::string_view s) -> nx_option_text { return {s.data(), s.size()}; }
    inline auto argument(std::string_view text, std::size_t file = NX_OPTION_NO_FILE) -> nx_option_value {
        return {.kind = NX_OPTION_STRING, .file = file, .text = string(text)};
    }

    struct Credentials {
        std::vector<std::string> files{std::string(uuid_text)};
        unsigned reads = 0;
        std::string error;

        // Values are borrowed by the real plugin throughout configure only.
        auto load(bool server, bool vision = false, std::string_view encryption_spec = {},
                  std::string_view packet = {}, void* batch = nullptr) -> void* {
            auto* api = nx_builtin_vless();
            auto* keys = nx_protocol_keyed(api);
            if (!nx_keyed_valid(keys) || !keys->configure) return nullptr;
            nx_passwords_v1 passwords{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), this, files.size(),
                [](void const*, std::size_t, std::uint32_t, Byte*, std::size_t) { return -1; }};
            std::vector<nx_option_node> children(files.size());
            std::vector<nx_option_value> names(files.size());
            std::vector<nx_option_property> props(files.size());
            std::vector<std::string> labels(files.size());
            for (std::size_t i = 0; i < files.size(); ++i) {
                labels[i] = std::format("user-{}", i);
                names[i] = argument(labels[i]);
                props[i] = {string("uuid-file"), argument(labels[i], i)};
                children[i] = server ? nx_option_node{.name = string("user"), .arguments = &names[i],
                    .argument_count = 1, .properties = &props[i], .property_count = 1}
                    : nx_option_node{.name = props[i].name, .arguments = &props[i].value, .argument_count = 1};
            }
            std::vector<nx_option_node> nodes{{.name = string("authentication"),
                .children = children.data(), .child_count = children.size()}};
            auto add = [&](std::string_view name, nx_option_value const& value) {
                nodes.push_back({.name = string(name), .arguments = &value, .argument_count = 1});
            };
            auto flow = argument(vision_flow), spec = argument(encryption_spec), mode = argument(packet);
            if (vision) add("flow", flow);
            if (!encryption_spec.empty()) add(server ? "decryption" : "encryption", spec);
            if (!packet.empty()) add("packet-encoding", mode);
            nx_options_v1 options{NX_OPTIONS_ABI, sizeof(nx_options_v1), nodes.data(), nodes.size(),
                files.empty() ? nullptr : &passwords, this,
                [](void* ctx, std::size_t index, nx_option_text* out) {
                    auto& owner = *static_cast<Credentials*>(ctx);
                    if (index >= owner.files.size()) return -1;
                    ++owner.reads;
                    *out = string(owner.files[index]);
                    return 0;
                },
                [](void* ctx, nx_option_text name, std::uint32_t) {
                    static_cast<Credentials*>(ctx)->error.assign(name.data, name.size);
                }};
            return keys->configure(relay::plugin::key_services(), server ? NX_INBOUND : NX_OUTBOUND,
                                   NX_PACKET_STREAM, &options, batch, nullptr, 0);
        }
    };

    using Configuration = std::unique_ptr<void, decltype(nx_protocol_v4::release)>;
    inline auto config(Credentials& credentials, bool server, bool vision = false,
                       std::string_view encryption_spec = {}, std::string_view packet = {}, void* batch = nullptr)
        -> Configuration {
        return {credentials.load(server, vision, encryption_spec, packet, batch), nx_builtin_vless()->release};
    }
    inline auto encode(Request const& request) -> std::vector<Byte> {
        std::vector<Byte> out(max_request);
        auto n = request.write(out);
        if (!n) return {};
        out.resize(*n);
        return out;
    }
}
