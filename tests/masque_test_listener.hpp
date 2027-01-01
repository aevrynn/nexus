#pragma once

namespace masque_test {
    inline auto inbound(std::string_view secret, std::string_view host = "localhost",
                        std::string_view network = "127.0.0.1/32") -> config::PluginSpec {
        auto options = std::format(R"(authority "{}"
listen-address "127.0.0.1"
authentication {{ bearer-file "{}"; }}
allow cidr="{}" first-port=1 last-port=65535
)", host, std::filesystem::path(secret).generic_string(), network);
        return {
            .library = "builtin:masque", .protocol = "masque",
            .structured_options = config::PluginSpec::parse_options(options).value()
        };
    }
}
