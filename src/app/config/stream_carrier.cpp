module config;
import std;
import config.kdl_common;
import glaze;
import platform.ip_address;

namespace config {
    using namespace config::kdl;
    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    auto parse_stream_transport(Node const&, bool)
        -> std::expected<std::variant<HttpUpgradeTransport, HttpTunnelTransport, HttpChannelProfile>, std::string>;
    auto parse_inbound_multiplex(Node const&) -> std::expected<InboundMultiplexConfig,std::string>;
    auto parse_finalmask(Node const&) -> std::expected<config::CarrierTransforms,std::string>;

    [[gnu::cold]] static auto tls_auth_library(Node const& field) -> std::expected<std::string, std::string> {
        if (field.tag || !field.arguments.empty() || field.properties.size() > 1 || field.children.empty())
            return error("invalid TLS authentication block");
        if (field.properties.empty()) {
            if (field.name == "reality") return std::string("module:reality");
            return error("TLS authentication requires library");
        }
        auto library = text_property(field, "library");
        if (!library || library->empty()) return error("invalid TLS authentication library");
        return *library;
    }

    [[gnu::cold]] auto parse_tls_auth_client(Node const& field) -> std::expected<TlsAuthOptions, std::string> {
        auto library = tls_auth_library(field);
        if (!library) return std::unexpected(std::move(library.error()));
        return TlsAuthOptions{std::move(*library), OptionBlock(field.children)};
    }

    [[gnu::cold]] static auto parse_tls_auth_server(Node const& field) -> std::expected<TlsAuthServer, std::string> {
        auto library = tls_auth_library(field);
        if (!library) return std::unexpected(std::move(library.error()));
        TlsAuthServer auth;
        auth.library = std::move(*library);
        std::vector<Node> options;
        for (auto const& item : field.children) {
            if (item.name == "fallback") {
                if (!auth.fallback_host.empty()) return error("duplicate TLS authentication fallback");
                if (auto parsed = parse_endpoint_node(item, auth.fallback_host, auth.fallback_port, "fallback"); !parsed)
                    return std::unexpected(std::move(parsed.error()));
            } else if (item.name == "fallback-resolver") {
                auto value = scalar(item);
                if (auth.fallback_resolver || !value || !valid_name(*value)) return error("invalid TLS fallback resolver");
                auth.fallback_resolver = *value;
            } else if (item.name == "certificate-file" || item.name == "signing-key-file") {
                auto value = scalar(item);
                auto& destination = item.name == "certificate-file" ? auth.certificate_file : auth.signing_key_file;
                if (!destination.empty() || !value || !absolute_path(*value)) return error("invalid TLS template path");
                destination = *value;
            } else options.push_back(item);
        }
        if (auth.fallback_host.empty() || auth.certificate_file.empty() != auth.signing_key_file.empty())
            return error("invalid TLS authentication fallback or template");
        auth.options = OptionBlock(std::move(options));
        return auth;
    }

    [[gnu::cold]] auto parse_stream_tls(Node const& child, StreamInbound& profile) -> std::expected<void, std::string> {
        if (child.tag || !child.arguments.empty() || !child.properties.empty()) return error("invalid stream TLS");
        bool reload_seen = false;
        for (auto const& field : child.children) {
            if (field.name == "reality" || field.name == "authentication") {
                if (profile.authentication) return error("duplicate TLS authentication");
                auto auth = parse_tls_auth_server(field);
                if (!auth) return std::unexpected(std::move(auth.error()));
                profile.authentication = std::move(*auth);
                continue;
            }
            auto matched = kdl::parse_shared_inbound_tls_field(field, profile.certificate_provider, profile.ech_key_file, &profile.alpn, profile.cert_hot_reload, reload_seen);
            if (!matched) return std::unexpected(std::move(matched.error()));
            if (*matched) continue;
            auto path = scalar(field);
            if (!path || !absolute_path(*path)) return error("stream TLS requires absolute file paths");
            if (field.name == "certificate-file" && profile.certificate_file.empty()) profile.certificate_file = *path;
            else if (field.name == "private-key-file" && profile.private_key_file.empty()) profile.private_key_file = *path;
            else return error("unsupported or duplicate stream TLS field");
        }
        if (profile.authentication) {
            if (!profile.certificate_file.empty() || !profile.private_key_file.empty() || !profile.certificate_provider.empty() || profile.cert_hot_reload)
                return error("stream TLS cannot combine a TLS authentication module with certificate files or certificate-provider");
        } else if (!profile.certificate_provider.empty()) {
            if (!profile.certificate_file.empty() || !profile.private_key_file.empty() || profile.cert_hot_reload)
                return error("stream TLS certificate-provider cannot be combined with static cert/key or cert-hot-reload");
        } else if (profile.certificate_file.empty() || profile.private_key_file.empty())
            return error("stream TLS requires certificate and key, certificate-provider, or a TLS authentication module");
        return {};
    }

    [[gnu::cold]] auto parse_stream_inbound(Node& node, std::string_view module, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        glaze::KdlDocument options;
        if (!module.empty()) result.plugin.emplace().library = std::format("module:{}", module);
        else if (!result.plugin) {
            auto parsed = parse_plugin_spec(node, result.plugin);
            if (!parsed) return std::unexpected(std::move(parsed.error()));
        }
        result.type = Inbound::admission;
        auto& profile = result.admission.emplace();
        bool tls = false;
        std::uint16_t port = 0;
        for (auto& child : node.children) {
            if (PluginSpec::is_field(child.name)) {
                if (!module.empty()) return error("unexpected stream declaration field: ", child.name);
                continue;
            }
            if (child.name == "listen") {
                if (port || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size() != 2)
                    return error("stream requires one listen with host and port");
                auto host = text_property(child, "host");
                auto raw = property(child, "port");
                auto n = raw ? integer(*raw) : std::nullopt;
                auto ip = host ? platform::parse_ip_address(*host) : std::nullopt;
                if (!host || !ip || !n || !*n || *n > 65535) return error("invalid stream listen address");
                result.listen_ipv6 = ip->size == 16;
                result.listen_host = *host;
                result.listen_address = ip->bytes;
                port = static_cast<std::uint16_t>(*n);
            } else if (child.name == "transport") {
                if (profile.transport || profile.http_tunnel || profile.http_channel) return error("duplicate stream listener transport");
                auto transport = parse_stream_transport(child, false);
                if (!transport) return std::unexpected(std::move(transport.error()));
                if (auto* tunnel = std::get_if<HttpTunnelTransport>(&*transport)) profile.http_tunnel = std::move(*tunnel);
                else if (auto* channel = std::get_if<HttpChannelProfile>(&*transport)) profile.http_channel = std::move(*channel);
                else profile.transport = std::move(std::get<HttpUpgradeTransport>(*transport));
            } else if (child.name == "multiplex") {
                if (profile.multiplex) return error("duplicate stream listener multiplex");
                auto parsed = parse_inbound_multiplex(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                profile.multiplex = std::move(*parsed);
            } else if (child.name == "finalmask") {
                if (profile.finalmask) return error("duplicate stream listener finalmask");
                auto parsed = parse_finalmask(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                profile.finalmask = std::move(*parsed);
            } else if (child.name == "tls") {
                if (std::exchange(tls, true)) return error("duplicate stream listener tls");
                if (auto ok = parse_stream_tls(child, profile); !ok) return std::unexpected(std::move(ok.error()));
            } else if (!module.empty()) {
                // User names bind quota and accounting before trusted module
                // loading. Only the module interprets credentials and flow.
                if (child.name == "authentication") {
                    for (auto const& user : child.children) {
                        auto name = argument(user);
                        if (user.name != "user" || !name || !valid_name(*name)) return error("invalid stream user");
                        result.user_limits.push_back({*name});
                    }
                }
                options.push_back(std::move(child));
            } else return error("unknown or duplicate stream listener field: ", child.name);
        }
        if (!module.empty()) {
            if (options.empty()) return error("missing stream listener options");
            result.plugin->structured_options = std::move(options);
        }
        if (!port) return error("stream requires a listener");
        if (!tls && (profile.http_tunnel || (profile.transport && profile.transport->websocket)))
            return error("gRPC and WebSocket listeners require authenticated TLS");
        if (profile.http_channel && profile.multiplex && profile.multiplex->enabled)
            return error("HTTP channel listener cannot use nested multiplexing");
        if (profile.http_channel && profile.http_channel->endpoint.version == http::channel::HttpVersion::http3 &&
            (!tls || profile.authentication)) return error("HTTP/3 requires ordinary TLS");
        return port;
    }
}
