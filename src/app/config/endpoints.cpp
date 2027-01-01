// Top-level endpoints {} (WireGuard, Tailscale, dispatch) and certificate-providers {} parsing.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_tailscale_endpoint(Node&, TailscaleEndpoint&) -> std::expected<void, std::string>;
    auto parse_openvpn_client_endpoint(Node&, OpenVpnClientEndpoint&) -> std::expected<void, std::string>;
    auto parse_ip_listener_endpoint(Node&, IpListenerEndpoint&) -> std::expected<void, std::string>;
    auto parse_openconnect_endpoint(Node&, OpenConnectEndpoint&) -> std::expected<void, std::string>;
    auto http3_datagram_transport(Node const&, std::string_view) -> bool;
    auto parse_http3_client_endpoint(Node&, Http3ClientEndpoint&) -> std::expected<void, std::string>;
    auto parse_http3_server_endpoint(Node&, Http3ServerEndpoint&) -> std::expected<void, std::string>;

    auto valid_ep_ifname(std::string_view name) noexcept -> bool {
        return !name.empty() && name.size() <= 15 && name != "." && name != ".." &&
               std::ranges::all_of(name, [](unsigned char c) noexcept {
                   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
               });
    }

    auto parse_endpoint_l3_field(Node const& c, EndpointL3Options& l3, std::uint16_t& seen,
                                 std::uint16_t min_mtu, std::uint16_t max_mtu, bool supports_on_demand)
        -> std::expected<bool, std::string> {
        auto bit = [&](unsigned b) noexcept -> bool { return (seen & (1u << b)) != 0; };
        auto mark = [&](unsigned b) noexcept { seen |= static_cast<std::uint16_t>(1u << b); };
        if (c.name == "system") {
            auto v = boolean(c);
            if (bit(0) || !v) return error("endpoint system requires one boolean");
            l3.system = *v; mark(0); return true;
        }
        if (c.name == "interface-name") {
            auto v = scalar(c);
            if (bit(1) || !v || !valid_ep_ifname(*v)) return error("invalid endpoint interface-name");
            l3.interface_name = *v; mark(1); return true;
        }
        if (c.name == "mtu") {
            auto v = integer(c);
            if (bit(2) || !v || *v < min_mtu || *v > max_mtu)
                return error(std::format("endpoint mtu must be {}..{}", min_mtu, max_mtu));
            l3.mtu = static_cast<std::uint16_t>(*v); mark(2); return true;
        }
        if (supports_on_demand && c.name == "on-demand") {
            auto v = boolean(c);
            if (bit(3) || !v) return error("endpoint on-demand requires one boolean");
            l3.on_demand = *v; mark(3); return true;
        }
        if (supports_on_demand && c.name == "idle-timeout-s") {
            auto v = integer(c);
            if (bit(4) || !v || *v < 10 || *v > 86400) return error("endpoint idle-timeout-s must be 10..86400");
            l3.idle_timeout_s = static_cast<std::uint32_t>(*v); mark(4); return true;
        }
        return false;
    }

    auto parse_endpoint_dial_field(Node const& c, std::optional<std::string>& detour,
                                   std::optional<std::string>& bootstrap_resolver,
                                   TcpSocketOptions& tcp_options, std::string_view label)
        -> std::expected<void, std::string> {
        if (c.name == "detour") {
            auto v = scalar(c);
            if (detour || !v || !valid_name(*v)) return error("invalid ", label, " detour");
            detour = *v;
            return {};
        }
        if (c.name == "domain-resolver") {
            auto v = scalar(c);
            if (bootstrap_resolver || !v || !valid_name(*v))
                return error("invalid ", label, " domain-resolver");
            bootstrap_resolver = *v;
            return {};
        }
        auto opt = parse_tcp_dial_option(c, tcp_options);
        if (!opt) return std::unexpected(std::move(opt.error()));
        if (!*opt) return error({"unsupported ", label, " endpoint field: ", c.name});
        return {};
    }

    namespace {
        // A named peer is a separate routable view. Keep the address for
        // bootstrap selection, and pass its complete subtree to the module.
        auto peer_address(Node const& field, auto& peer) -> std::expected<void, std::string> {
            auto host = text_property(field, "host");
            auto value = property(field, "port");
            auto port = value ? integer(*value) : std::nullopt;
            if (!peer.host.empty() || field.tag || !field.arguments.empty() || !field.children.empty() ||
                field.properties.size() != 2 || !host || !endpoint_name(*host) || !port || !*port || *port > 65535)
                return error("invalid endpoint peer server");
            peer.host = *host;
            peer.port = static_cast<std::uint16_t>(*port);
            return {};
        }

        [[gnu::cold, clang::minsize]] auto parse_wireguard_endpoint(Node& node, WireGuardEndpoint& out)
            -> std::expected<void, std::string> {
            std::uint16_t seen{};
            bool timeout = false;
            std::unordered_set<std::string_view> tags;
            auto index_peer = [&](Node const& block) -> std::expected<void, std::string> {
                if (block.name != "peer" || block.tag || !block.properties.empty() || block.arguments.size() > 1)
                    return error("invalid endpoint peer block");
                auto& peer = out.peers.emplace_back();
                if (!block.arguments.empty()) {
                    auto name = argument(block);
                    if (!name || !valid_name(*name) || !tags.insert(*name).second)
                        return error("invalid or duplicate endpoint peer tag");
                    peer.tag = *name;
                }
                for (auto const& field : block.children) {
                    if (field.name != "server") continue;
                    if (auto r = peer_address(field, peer); !r) return r;
                }
                if (peer.host.empty()) return error("endpoint peer requires server");
                return {};
            };

            glaze::KdlDocument options;
            options.reserve(node.children.size());
            for (auto& field : node.children) {
                auto l3 = parse_endpoint_l3_field(field, out.l3, seen, 68, 1500, true);
                if (!l3) return std::unexpected(std::move(l3.error()));
                if (*l3) {
                    if (field.name != "system" && field.name != "interface-name") options.push_back(std::move(field));
                    continue;
                }
                if (field.name == "connect-timeout-ms") {
                    auto value = connect_timeout(field);
                    if (std::exchange(timeout, true) || !value) return error("invalid endpoint connect-timeout-ms");
                    out.connect_timeout_ms = *value;
                    continue;
                }
                if (field.name == "detour" || field.name == "domain-resolver") {
                    auto r = parse_endpoint_dial_field(field, out.detour, out.bootstrap_resolver, out.tcp_options, "IP");
                    if (!r) return r;
                    continue;
                }
                auto dial = parse_tcp_dial_option(field, out.tcp_options);
                if (!dial) return std::unexpected(std::move(dial.error()));
                if (*dial) continue;
                if (field.name == "server") {
                    if (auto r = peer_address(field, out); !r) return r;
                } else if (field.name == "local-address") {
                    for (auto const& value : field.arguments)
                        if (auto address = string(value)) out.addresses.push_back(*address);
                } else if (field.name == "peer") {
                    if (auto r = index_peer(field); !r) return r;
                } else if (field.name == "peers") {
                    for (auto const& peer : field.children)
                        if (auto r = index_peer(peer); !r) return r;
                }
                options.push_back(std::move(field));
            }
            if (out.peers.empty() == out.host.empty()) return error("endpoint requires server or peer blocks");
            if (!out.peers.empty()) {
                out.host = out.peers.front().host;
                out.port = out.peers.front().port;
            }
            if (out.l3.on_demand && out.detour) return error("on-demand endpoint cannot use detour");
            if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "wg0";
            out.application.structured_options = std::move(options);
            return {};
        }
    }

    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    [[gnu::cold, clang::minsize]] auto parse_plugin_endpoint(Node& node, PluginEndpoint& result) -> std::expected<void, std::string> {
        std::optional<PluginSpec> spec;
        if (auto ok = parse_plugin_spec(node, spec); !ok) return ok;
        result.spec = std::move(*spec);
        std::uint16_t seen = 0;
        bool timeout = false;
        for (auto const& c : node.children) {
            if (PluginSpec::is_field(c.name)) continue;
            auto parsed = parse_endpoint_l3_field(c, result.l3, seen, 68, 65535, false);
            if (!parsed) return std::unexpected(std::move(parsed.error()));
            if (*parsed) {
                if (c.name == "mtu") result.explicit_mtu = true;
                continue;
            }
            result.explicit_dial = true;
            if (c.name == "connect-timeout-ms") {
                auto v = connect_timeout(c);
                if (std::exchange(timeout, true) || !v) return error("invalid plugin endpoint connect-timeout-ms");
                result.connect_timeout_ms = *v;
            } else if (c.name == "client-cert-file" || c.name == "client-key-file") {
                auto& path = c.name == "client-cert-file" ? result.client_cert_file : result.client_key_file;
                auto value = scalar(c);
                if (path || !value || !absolute_path(*value)) return error("invalid plugin endpoint ", c.name);
                path = *value;
            } else if (auto ok = parse_endpoint_dial_field(c, result.detour, result.bootstrap_resolver,
                                                           result.tcp_options, "plugin"); !ok) {
                return std::unexpected(std::move(ok.error()));
            }
        }
        if (result.l3.system && result.l3.interface_name.empty()) result.l3.interface_name = "nx0";
        if (!result.l3.system && !result.l3.interface_name.empty()) return error("interface-name requires system #true");
        if (result.spec.host && !result.spec.host->outbound.empty() && result.detour)
            return error("plugin endpoint cannot combine host-stream and detour");
        if (bool(result.client_cert_file) != bool(result.client_key_file))
            return error("plugin endpoint client-cert-file and client-key-file must be supplied together");
        if (result.client_cert_file && (!result.spec.host || !result.spec.host->tls))
            return error("plugin endpoint client credentials require host-tls");
        return {};
    }

    [[gnu::cold, clang::minsize]] auto append_endpoint(Node& node, std::vector<NamedEndpoint>& entries) -> std::expected<void, std::string> {
        auto name = argument(node);
        auto type = text_property(node, "type");
        if (!name || !valid_name(*name) || !type || node.properties.size() != 1)
            return error("endpoint requires a unique tag and type property");
        auto kind = parse_endpoint_kind(*type);
        if (!kind) return error("unsupported endpoint type: ", *type);
        if (*kind == EndpointKind::plugin && std::ranges::any_of(node.children, [](Node const& field) {
            if (field.name != "transport") return false;
            auto value = scalar(field);
            return value && *value == "mesh";
        })) kind = EndpointKind::tailscale;
        if (*kind == EndpointKind::plugin && std::ranges::any_of(node.children, [](Node const& field) {
            if (field.name != "transport") return false;
            auto value = scalar(field);
            return value && *value == "ip-listener";
        })) kind = EndpointKind::ip_listener;
        if (*kind == EndpointKind::plugin && http3_datagram_transport(node, *type)) {
            kind = std::ranges::contains(node.children, "listen", &Node::name)
                ? EndpointKind::masque_server : EndpointKind::masque_client;
        }
        // Keep the variant in its final vector slot throughout parsing.
        auto append = [&]<class T>(std::expected<void, std::string> (*parse)(Node&, T&))
            -> std::expected<void, std::string> {
            auto& entry = entries.emplace_back();
            auto& config = entry.config.emplace<T>();
            if (auto parsed = parse(node, config); !parsed) {
                entries.pop_back();
                return parsed;
            }
            entry.kind = *kind;
            entry.name = *name;
            config.l3.tag = *name;
            return {};
        };
        switch (*kind) {
        case EndpointKind::plugin: return append(parse_plugin_endpoint);
        case EndpointKind::wireguard: return append(parse_wireguard_endpoint);
        case EndpointKind::tailscale: return append(parse_tailscale_endpoint);
        case EndpointKind::openvpn_client: return append(parse_openvpn_client_endpoint);
        case EndpointKind::ip_listener: return append(parse_ip_listener_endpoint);
        case EndpointKind::openconnect: return append(parse_openconnect_endpoint);
        case EndpointKind::masque_client: return append(parse_http3_client_endpoint);
        case EndpointKind::masque_server: return append(parse_http3_server_endpoint);
        }
        return error("unsupported endpoint type");
    }

    [[gnu::cold, clang::minsize]] auto parse_certificate_providers_node(Node const& block, std::vector<CertificateProviderConfig>& out)
        -> std::expected<void, std::string> {
        if (block.tag || !block.arguments.empty() || !block.properties.empty())
            return error("certificate-providers takes child nodes only");
        for (auto const& c : block.children) {
            std::string tag, kind_str;
            if (c.name == "certificate-provider") {
                auto n = argument(c);
                auto t = text_property(c, "type");
                if (!n || !valid_name(*n) || !t) return error("certificate-provider requires tag and type");
                tag = *n; kind_str = *t;
            } else if (c.name == "tailscale") {
                auto n = argument(c);
                if (!n || !valid_name(*n)) return error("tailscale certificate-provider requires tag");
                tag = *n; kind_str = "tailscale";
            } else {
                return error("unsupported certificate-provider entry: ", c.name);
            }
            if (kind_str != "tailscale")
                return error("unsupported certificate-provider type: ", kind_str);
            if (tag == "acme" || std::ranges::any_of(out, [&](auto const& p) { return p.name == tag; }))
                return error("duplicate or reserved certificate-provider tag: ", tag);
            std::string ep_tag;
            std::size_t expected_props = c.name == "certificate-provider" ? 1u : 0u;
            if (auto ep_prop = text_property(c, "endpoint")) {
                if (!valid_name(*ep_prop)) return error("invalid certificate-provider endpoint");
                ep_tag = *ep_prop;
                ++expected_props;
            }
            if (c.properties.size() != expected_props)
                return error("unsupported property on certificate-provider ", tag);
            for (auto const& ch : c.children) {
                if (ch.name == "endpoint") {
                    auto v = scalar(ch);
                    if (!ep_tag.empty() || !v || !valid_name(*v))
                        return error("invalid or duplicate certificate-provider endpoint");
                    ep_tag = *v;
                } else {
                    return error("unsupported certificate-provider field: ", ch.name);
                }
            }
            if (ep_tag.empty()) return error("tailscale certificate-provider requires endpoint");
            out.push_back({std::move(tag), CertificateProviderKind::tailscale, std::move(ep_tag)});
        }
        return {};
    }

    [[gnu::cold, clang::minsize]] auto validate_certificate_providers(Config const& config)
        -> std::expected<void, std::string> {
        for (auto const& cp : config.certificate_providers) {
            if (cp.kind == CertificateProviderKind::tailscale) {
                auto ep = std::ranges::find(config.endpoints, cp.endpoint_tag, &NamedEndpoint::name);
                if (ep == config.endpoints.end() || ep->kind != EndpointKind::tailscale || ep->is_exit_view())
                    return kdl::error({"certificate-provider '", cp.name, "' requires a tailscale endpoint: ", cp.endpoint_tag});
            }
        }
        auto check_cert_provider = [&](std::string_view provider) -> std::expected<void, std::string> {
            if (provider.empty()) return {};
            if (provider == "acme" && config.services.acme.has_value()) return {};
            if (std::ranges::any_of(config.certificate_providers, [&](auto const& p) { return p.name == provider; }))
                return {};
            return kdl::error("TLS certificate-provider references unconfigured provider: ", provider);
        };
        for (auto const& in : config.inbounds) {
            if (in.admission && in.admission->http_channel &&
                in.admission->http_channel->endpoint.version == xhttp::HttpVersion::http3 &&
                !in.admission->ech_key_file.empty())
                return kdl::error("HTTP/3 channel listener does not support TLS ech-key-file");
            if (in.admission) { if (auto ok = check_cert_provider(in.admission->certificate_provider); !ok) return ok; }
            if (in.quic_app) { if (auto ok = check_cert_provider(in.quic_app->certificate_provider); !ok) return ok; }
            if (in.masque) { if (auto ok = check_cert_provider(in.masque->certificate_provider); !ok) return ok; }
            if (in.http) { if (auto ok = check_cert_provider(in.http->certificate_provider); !ok) return ok;
                if (in.http->has_tls && in.http->http3 && !in.http->ech_key_file.empty())
                    return kdl::error("HTTP/3 inbound does not support TLS ech-key-file"); }
        }
        for (auto const& ep : config.endpoints) {
            if (auto const* ms = std::get_if<Http3ServerEndpoint>(&ep.config)) { if (auto ok = check_cert_provider(ms->certificate_provider); !ok) return ok; }
        }
        return {};
    }
}
