module config;
import std;
import glaze;
import config.kdl_common;
import platform.ip_address;

namespace config {
    using namespace kdl;
    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    auto parse_finalmask(Node const&) -> std::expected<config::CarrierTransforms, std::string>;
    auto parse_tcp_dial_option(Node const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_quic_tls_block(Node const&, std::string&, std::string&, TlsKeyExchange&, TlsFingerprint&,
        QuicEchOptions&, std::vector<std::array<std::uint8_t, 32>>&, std::string_view,
        std::vector<std::uint8_t>*, bool) -> std::expected<void, std::string>;

    auto quic_application(Node const& node, std::string_view type) -> bool {
        if (type == "tuic" || type == "hysteria2") return true;
        if (type != "plugin") return false;
        return std::ranges::any_of(node.children, [](Node const& field) {
            if (field.name != "transport") return false;
            auto value = scalar(field);
            return value && *value == "quic";
        });
    }

    namespace {
        struct Options {
            glaze::KdlDocument nodes;
            bool explicit_library;
            bool transport = false;

            auto collect(Node& child) -> std::expected<void, std::string> {
                if (!explicit_library) {
                    nodes.push_back(std::move(child));
                    return {};
                }
                if (child.name == "transport") {
                    auto name = scalar(child);
                    if (std::exchange(transport, true) || !name || *name != "quic")
                        return error("invalid QUIC plugin transport");
                } else if (child.name != "library" && child.name != "protocol" && child.name != "options")
                    return error("unknown QUIC plugin field: ", child.name);
                return {};
            }

            auto finish(Node& node, std::string_view type, PluginSpec& spec)
                -> std::expected<std::span<Node const>, std::string> {
                if (explicit_library) {
                    std::optional<PluginSpec> selected;
                    if (auto parsed = parse_plugin_spec(node, selected); !parsed) return std::unexpected(parsed.error());
                    if (!selected || !selected->structured_options || selected->host)
                        return error("QUIC plugin requires structured options and a transport binding");
                    spec = std::move(*selected);
                } else {
                    spec.library = "module:" + std::string(type);
                    spec.structured_options = std::move(nodes);
                }
                return spec.structured_options.nodes();
            }
        };

        // This static projection supplies route metadata before any
        // dynamic library is loaded. Authentication belongs to prepare.
        auto collect_principals(std::span<Node const> nodes, QuicAppInbound& cfg) -> void {
            for (auto const& block : nodes) {
                if (block.name != "authentication") continue;
                for (auto const& child : block.children)
                    if (auto name = argument(child); child.name == "user" && name && valid_name(*name))
                        cfg.principals.push_back(*name);
            }
        }
        auto supports_udp(std::span<Node const> nodes) -> bool {
            for (auto const& block : nodes) {
                if (block.name != "quic") continue;
                for (auto const& child : block.children)
                    if (child.name == "udp" && boolean(child) == false) return false;
            }
            return true;
        }
    }

    [[gnu::cold]] auto parse_quic_inbound(Node& node, std::string_view type, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        auto tag = argument(node);
        if (!tag || !valid_name(*tag) || node.properties.size() != 1) return error("invalid QUIC inbound");
        result.type = Inbound::quic_app;
        auto& cfg = result.quic_app.emplace();
        if (type == "tuic") cfg.label = QuicAppInbound::Label::tuic;
        if (type == "hysteria2") cfg.label = QuicAppInbound::Label::hysteria2;
        Options options{{}, type == "plugin"};
        bool tls = false;
        for (auto& child : node.children) {
            if (child.name == "listen") {
                auto host = text_property(child, "host");
                auto value = property(child, "port");
                auto port = value ? integer(*value) : std::nullopt;
                if (result.port || child.tag || !child.arguments.empty() || !child.children.empty() ||
                    child.properties.size() != 2 || !host || !port || !*port || *port > 65535)
                    return error("invalid or duplicate QUIC listen");
                auto ip = platform::parse_ip_address(*host);
                if (!ip) return error("QUIC listen requires a numeric IP without a zone");
                result.listen_ipv6 = ip->size == 16;
                cfg.listen_address = ip->bytes;
                cfg.listen_host = *host;
                result.port = static_cast<std::uint16_t>(*port);
            } else if (child.name == "tls") {
                if (std::exchange(tls, true)) return error("duplicate QUIC inbound TLS");
                if (auto parsed = parse_inbound_tls(child, cfg); !parsed) return std::unexpected(parsed.error());
            } else if (child.name == "finalmask") {
                if (cfg.finalmask) return error("duplicate QUIC finalmask");
                auto mask = parse_finalmask(child);
                if (!mask) return std::unexpected(mask.error());
                if (mask->has_tcp()) return error("QUIC accepts only UDP masks");
                cfg.finalmask = std::move(*mask);
            } else if (auto ok = options.collect(child); !ok) return std::unexpected(ok.error());
        }
        if (!result.port || !tls) return error("QUIC inbound requires listen and TLS");
        auto nodes = options.finish(node, type, cfg.plugin);
        if (!nodes) return std::unexpected(nodes.error());
        collect_principals(*nodes, cfg);
        return result.port;
    }

    [[gnu::cold]] auto parse_quic_outbound(Node& node, std::string_view type, QuicAppOutbound& cfg)
        -> std::expected<void, std::string> {
        Options options{{}, type == "plugin"};
        bool tls = false, timeout = false;
        for (auto& child : node.children) {
            if (child.name == "server") {
                if (cfg.port) return error("duplicate QUIC server");
                if (auto ok = parse_endpoint_node(child, cfg.host, cfg.port, "QUIC server"); !ok) return ok;
            } else if (child.name == "tls") {
                if (std::exchange(tls, true)) return error("duplicate QUIC outbound TLS");
                if (auto ok = parse_quic_tls_block(child, cfg.server_name, cfg.ca_file, cfg.key_exchange,
                    cfg.fingerprint, cfg.ech, cfg.certificate_sha256, "QUIC", nullptr, true); !ok) return ok;
            } else if (child.name == "connect-timeout-ms") {
                auto value = connect_timeout(child);
                if (std::exchange(timeout, true) || !value) return error("invalid QUIC connect-timeout-ms");
                cfg.connect_timeout_ms = *value;
            } else if (child.name == "domain-resolver" || child.name == "detour") {
                auto value = scalar(child);
                auto& slot = child.name == "detour" ? cfg.detour : cfg.bootstrap_resolver;
                if (slot || !value || !valid_name(*value)) return error("invalid QUIC outbound dependency");
                slot = *value;
            } else if (child.name == "finalmask") {
                if (cfg.finalmask) return error("duplicate QUIC finalmask");
                auto mask = parse_finalmask(child);
                if (!mask) return std::unexpected(mask.error());
                if (mask->has_tcp()) return error("QUIC accepts only UDP masks");
                cfg.finalmask.emplace(std::move(*mask));
            } else {
                auto parsed = parse_tcp_dial_option(child, cfg.tcp_options);
                if (!parsed) return std::unexpected(parsed.error());
                if (!*parsed) if (auto ok = options.collect(child); !ok) return ok;
            }
        }
        if (!cfg.port || !tls) return error("QUIC outbound requires server and TLS");
        if (cfg.tcp_options.tcp_configured()) return error("TCP-only dial options are not valid for QUIC");
        auto nodes = options.finish(node, type, cfg.plugin);
        if (!nodes) return std::unexpected(nodes.error());
        cfg.udp = supports_udp(*nodes);
        return {};
    }
}
