module;
#include "../../../../include/nexus/protocol_options.h"
export module cli.tor_config;
import std;
import config;
import relay.plugin;
import relay.plugin_options;

namespace cli::tor {
    using Config = config::TorServiceConfig;
    static auto validate_outbound(Config const& cfg) -> std::expected<void, std::string> {
        auto const& host = cfg.socks_host;
        if (host.empty() || host.size() > 253 || !cfg.socks_port || host.contains('\0') ||
            host.find_first_of("\r\n") != host.npos)
            return std::unexpected("Tor socks-host and socks-port are required");
        if (!cfg.allow_remote_socks && host != "127.0.0.1" && host != "::1" && host != "localhost")
            return std::unexpected("Tor socks-host must be loopback unless allow-remote-socks is enabled");
        return {};
    }

    export [[nodiscard]] auto outbound(Config const& cfg, std::uint32_t timeout_ms = 15000)
        -> std::expected<config::TcpProxyOutbound, std::string> {
        if (auto ok = validate_outbound(cfg); !ok) return std::unexpected(std::move(ok.error()));
        return config::TcpProxyOutbound{
            .protocol = config::TcpProxyProtocol::plugin,
            .plugin = config::PluginSpec{.library = "builtin:tor", .options = cfg.isolate_streams ? "isolate" : "shared"},
            .host = cfg.socks_host,
            .port = cfg.socks_port,
            .connect_timeout_ms = timeout_ms
        };
    }

    export [[nodiscard]] auto prepare_control(Config const& cfg) -> std::expected<relay::plugin::Handle, std::string> {
        if (auto ok = validate_outbound(cfg); !ok) return std::unexpected(std::move(ok.error()));

        // Project native fields onto the same KDL view as an explicit service.
        // Values borrow the configuration for this call, including credentials.
        std::array<nx_option_value, 4> values{};
        std::array<nx_option_node, 4> nodes{};
        std::size_t count = 0;
        auto append = [&](std::string_view field, nx_option_value value) {
            values[count] = value;
            nodes[count] = {.name = {field.data(), field.size()},
                            .arguments = &values[count], .argument_count = 1};
            ++count;
        };
        auto text = [](std::string_view input) -> nx_option_value {
            return {.kind = NX_OPTION_STRING, .file = NX_OPTION_NO_FILE, .text = {input.data(), input.size()}};
        };
        append("control-host", text(cfg.control_host));
        append("control-port", {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = cfg.control_port});
        if (!cfg.control_password.empty()) append("control-password", text(cfg.control_password));
        if (!cfg.cookie_hex.empty()) append("cookie-hex", text(cfg.cookie_hex));

        relay::plugin::Options options;
        if (auto ok = options.assign(std::span{nodes}.first(count)); !ok)
            return std::unexpected(std::move(ok.error()));
        auto profile = relay::plugin::bind_control("tor", options.get());
        if (!profile) {
            if (auto field = options.error(); !field.empty())
                return std::unexpected("Tor service rejected " + field);
        }
        return profile;
    }

    export [[nodiscard]] auto validate_config(Config const& cfg) -> std::expected<void, std::string> {
        auto profile = prepare_control(cfg);
        if (!profile) return std::unexpected(std::move(profile.error()));
        return {};
    }
}
