// HTTP/3 datagram applications share the same listener, dial and device
// fields. Preserve the remaining KDL in order for the selected module.
module config;
import std;
import config.kdl_common;
import platform.ip_address;
import glaze;

namespace config {
    using namespace kdl;
    auto parse_transport_plugin(Node&, PluginSpec&) -> std::expected<void, std::string>;
    auto parse_tcp_dial_option(Node const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_quic_tls_block(Node const&, std::string&, std::string&, TlsKeyExchange&, TlsFingerprint&,
        QuicEchOptions&, std::vector<std::array<std::uint8_t, 32>>&,
        std::string_view, std::vector<std::uint8_t>*, bool) -> std::expected<void, std::string>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t, std::uint16_t, bool)
        -> std::expected<bool, std::string>;
    auto valid_ep_ifname(std::string_view name) noexcept -> bool;

    auto http3_datagram_transport(Node const& node, std::string_view type) -> bool {
        if (type == "masque") return true;
        if (type != "plugin") return false;
        return std::ranges::any_of(node.children, [](Node const& field) {
            if (field.name != "transport") return false;
            auto value = scalar(field);
            return value && *value == "http3-datagram";
        });
    }

    namespace {
        struct Http3Options {
            bool external, selected = false;
            glaze::KdlDocument document;

            explicit Http3Options(Node const& node) {
                auto* type = text_property(node, "type");
                external = type && *type == "plugin";
            }

            auto collect(this Http3Options& self, Node& field) -> std::expected<void, std::string> {
                if (!self.external) self.document.push_back(std::move(field));
                else if (field.name == "transport") {
                    auto name = scalar(field);
                    if (std::exchange(self.selected, true) || !name || *name != "http3-datagram")
                        return error("invalid HTTP/3 datagram transport");
                } else if (field.name == "options") {
                    self.document.append_range(field.children | std::views::as_rvalue);
                } else if (field.name != "library" && field.name != "protocol")
                    return error("unsupported HTTP/3 transport field: ", field.name);
                return {};
            }

            auto finish(this Http3Options& self, Node& node, PluginSpec& spec, std::string_view protocol)
                -> std::expected<void, std::string> {
                if (self.external) {
                    if (!self.selected) return error("HTTP/3 application requires a transport binding");
                    if (auto ok = parse_transport_plugin(node, spec); !ok) return ok;
                } else {
                    spec.library = "module:masque";
                    spec.protocol = protocol;
                }
                spec.structured_options = std::move(self.document);
                return {};
            }

            auto copy(this Http3Options const& self, std::string_view field, std::vector<std::string>& values) -> void {
                for (auto const& option : self.document) if (option.name == field)
                    for (auto const& value : option.arguments)
                        if (auto* s = string(value)) values.push_back(*s);
            }

            auto network(this Http3Options& self, EndpointL3Options const& l3) -> void {
                self.document.push_back({.name = "system", .arguments = {{l3.system, {}}}});
                self.document.push_back({.name = "mtu", .arguments = {{std::uint64_t(l3.mtu), {}}}});
            }
        };

        template<class T>
        auto client(Node& node, T& out) -> std::expected<void, std::string> {
            constexpr bool endpoint = std::same_as<T, Http3ClientEndpoint>;
            Http3Options options(node);
            bool tls = false, connect = false, handshake = false, idle = false, memory = false;
            std::uint16_t seen = 0;
            for (auto& field : node.children) {
                if constexpr (endpoint) {
                    auto parsed = parse_endpoint_l3_field(field, out.l3, seen, 1280, 1500, true);
                    if (!parsed) return std::unexpected(parsed.error());
                    if (*parsed) continue;
                }
                if (field.name == "server") {
                    if (out.port) return error("duplicate HTTP/3 server");
                    if (auto ok = parse_endpoint_node(field, out.host, out.port, "HTTP/3 server"); !ok) return ok;
                } else if (field.name == "tls") {
                    if (std::exchange(tls, true)) return error("duplicate HTTP/3 TLS");
                    if (auto ok = parse_quic_tls_block(field, out.server_name, out.ca_file, out.key_exchange,
                        out.fingerprint, out.ech, out.certificate_sha256, "HTTP/3", &out.remote_public_key_spki,
                        !endpoint); !ok) return ok;
                } else if (field.name == "handshake-timeout-ms" || field.name == "idle-timeout-ms" ||
                           field.name == "connect-timeout-ms") {
                    bool is_idle = field.name == "idle-timeout-ms", is_connect = field.name == "connect-timeout-ms";
                    auto& flag = is_idle ? idle : is_connect ? connect : handshake;
                    auto value = integer(field);
                    if (std::exchange(flag, true) || !value || !*value || *value > (is_idle ? 86400000 : 3600000))
                        return error("invalid HTTP/3 timeout: ", field.name);
                    (is_idle ? out.idle_timeout_ms : is_connect ? out.connect_timeout_ms : out.handshake_timeout_ms)
                        = static_cast<std::uint32_t>(*value);
                } else if (field.name == "native-bytes") {
                    auto n = integer(field);
                    if (std::exchange(memory, true) || !n || *n < 65536 || *n > (endpoint ? 256ull : 1024ull) << 20)
                        return error("invalid HTTP/3 native-bytes");
                    out.native_bytes = *n;
                } else if (field.name == "domain-resolver" || field.name == "detour") {
                    auto value = scalar(field);
                    auto& target = field.name == "detour" ? out.detour : out.bootstrap_resolver;
                    if (target || !value || !valid_name(*value)) return error("invalid HTTP/3 dependency");
                    target = *value;
                } else {
                    auto parsed = parse_tcp_dial_option(field, out.tcp_options);
                    if (!parsed) return std::unexpected(parsed.error());
                    if (!*parsed) if (auto ok = options.collect(field); !ok) return ok;
                }
            }
            if (!out.port || (!endpoint && !tls)) return error("HTTP/3 application requires server and TLS");
            if (out.tcp_options.tcp_configured()) return error("TCP-only dial options are invalid for HTTP/3");
            if constexpr (endpoint) {
                if ((seen & (1u << 4)) && !out.l3.on_demand) return error("idle-timeout-s requires on-demand");
                if (out.l3.system && out.l3.on_demand) return error("system TUN does not support on-demand");
                if (out.server_name.empty()) out.server_name = out.host;
                if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = options.external ? "nx0" : "masque0";
                if (!options.external && !std::ranges::contains(options.document, "authority", &Node::name))
                    options.document.push_back({.name = "authority", .arguments = {{out.server_name, {}}}});
                options.copy("local-address", out.local_addresses);
                options.copy("advertise-routes", out.advertise_routes);
                options.network(out.l3);
            }
            return options.finish(node, out.application, endpoint ? "masque-client" : "masque");
        }

        template<class T>
        auto server(Node& node, T& out, bool& ipv6, std::uint16_t& port) -> std::expected<void, std::string> {
            constexpr bool endpoint = std::same_as<T, Http3ServerEndpoint>;
            Http3Options options(node);
            std::uint16_t seen = 0;
            bool tls = false, memory = false, timeout = false;
            for (auto& field : node.children) {
                if constexpr (endpoint) {
                    auto parsed = parse_endpoint_l3_field(field, out.l3, seen, 1280, 1500, false);
                    if (!parsed) return std::unexpected(parsed.error());
                    if (*parsed) continue;
                } else {
                    if (field.name == "dns-timeout-ms") {
                        auto value = integer(field);
                        if (std::exchange(timeout, true) || !value || !*value || *value > 60000)
                            return error("invalid HTTP/3 DNS timeout");
                        out.dns_timeout_ms = *value;
                        continue;
                    }
                    if (field.name == "interface-name" && options.external) {
                        auto value = scalar(field);
                        if (!value || !valid_ep_ifname(*value) || !out.interface_name.empty())
                            return error("invalid HTTP/3 interface-name");
                        out.interface_name = *value;
                        continue;
                    }
                    if (field.name == "connect-ip" && !options.external) {
                        for (auto const& child : field.children) {
                            if (child.name != "interface-name") continue;
                            auto value = scalar(child);
                            if (!value || !valid_ep_ifname(*value) || !out.interface_name.empty())
                                return error("invalid HTTP/3 interface-name");
                            out.interface_name = *value;
                        }
                    }
                }
                if (field.name == "listen") {
                    auto host = text_property(field, "host");
                    auto value = property(field, "port");
                    auto number = value ? integer(*value) : std::nullopt;
                    if (port || field.tag || !field.arguments.empty() || !field.children.empty() ||
                        field.properties.size() != 2 || !host || !number || !*number || *number > 65535)
                        return error("invalid HTTP/3 listener");
                    auto ip = platform::parse_ip_address(*host);
                    if (!ip) return error("HTTP/3 listen requires a numeric address");
                    out.listen_address = ip->bytes;
                    out.listen_host = *host;
                    ipv6 = ip->size == 16;
                    port = static_cast<std::uint16_t>(*number);
                } else if (field.name == "tls") {
                    if (std::exchange(tls, true)) return error("duplicate HTTP/3 TLS");
                    if (auto ok = kdl::parse_inbound_tls(field, out); !ok) return ok;
                } else if (field.name == "native-bytes") {
                    auto n = integer(field);
                    if (std::exchange(memory, true) || !n || *n < 65536 || *n > (endpoint ? 256ull : 1024ull) << 20)
                        return error("invalid HTTP/3 native-bytes");
                    out.native_bytes = *n;
                } else if (auto ok = options.collect(field); !ok) return ok;
            }
            if (!port || !tls) return error("HTTP/3 listener requires listen and TLS");
            options.document.push_back({.name = "listen-address", .arguments = {{out.listen_host, {}}}});
            if constexpr (endpoint) {
                if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = options.external ? "nx0" : "masques0";
                if (!options.external && !std::ranges::contains(options.document, "authority", &Node::name))
                    options.document.push_back({.name = "authority", .arguments = {{out.listen_host, {}}}});
                options.copy("address", out.addresses);
                options.network(out.l3);
            } else if (!out.interface_name.empty()) {
                options.document.push_back({.name = "system", .arguments = {{true, {}}}});
            }
            return options.finish(node, out.application, endpoint ? "masque-server" : "masque");
        }
    }

    auto parse_http3_listener(Node& node, InboundConfig& out) -> std::expected<std::uint16_t, std::string> {
        auto tag = argument(node);
        if (!tag || !valid_name(*tag) || node.properties.size() != 1) return error("invalid HTTP/3 inbound");
        out.type = Inbound::http3_datagrams;
        auto& cfg = out.http3_datagrams.emplace();
        if (auto ok = server(node, cfg, out.listen_ipv6, out.port); !ok) return std::unexpected(ok.error());
        return out.port;
    }
    auto parse_http3_tunnel(Node& node, Http3TunnelPlan& out) -> std::expected<void, std::string> {
        return client(node, out);
    }
    auto parse_http3_client_endpoint(Node& node, Http3ClientEndpoint& out) -> std::expected<void, std::string> {
        return client(node, out);
    }
    auto parse_http3_server_endpoint(Node& node, Http3ServerEndpoint& out) -> std::expected<void, std::string> {
        return server(node, out, out.listen_ipv6, out.listen_port);
    }
}
