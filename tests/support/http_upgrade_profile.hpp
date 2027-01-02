#pragma once
#include "../../include/nexus/protocol_http_upgrade.h"

namespace upgrade_test {
    struct Field { std::string_view name, value; };

    inline auto profile(bool client, std::string_view authority = {}, std::string_view path = "/",
        std::span<Field const> fields = {}) -> std::expected<httpupgrade::Profile, httpupgrade::Status> {
        auto module = relay::plugin_descriptor("module:httpupgrade", {}, NX_TRANSPORT);
        if (!module) return std::unexpected(httpupgrade::Status::upgrade);
        std::vector<std::array<nx_option_value, 2>> arguments(fields.size());
        std::vector<nx_option_node> headers;
        for (std::size_t i = 0; i < fields.size(); ++i) {
            auto [name, value] = fields[i];
            arguments[i] = {{
                {.kind = NX_OPTION_STRING, .file = NX_OPTION_NO_FILE, .text = {name.data(), name.size()}},
                {.kind = NX_OPTION_STRING, .file = NX_OPTION_NO_FILE, .text = {value.data(), value.size()}},
            }};
            headers.push_back({.name = {"header", 6}, .arguments = arguments[i].data(), .argument_count = 2});
        }
        nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1),
                              .nodes = headers.data(), .count = headers.size()};
        return httpupgrade::Profile::bind(nx_protocol_http_upgrade(*module),
            {{authority.data(), authority.size()}, {path.data(), path.size()}, &options,
             static_cast<std::uint8_t>(client)});
    }
}
