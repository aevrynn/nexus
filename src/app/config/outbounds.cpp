module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using kdl::Node;
    using kdl::error;
    auto parse_direct_dial(Node const&, Config&) -> std::expected<void, std::string>;
    auto parse_stream_outbound(Node&, std::string_view, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto shadowsocks_outbound(Node&, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto parse_password_tls_outbound(Node&, std::string_view, TcpProxyOutbound&)
        -> std::expected<void, std::string>;
    auto quic_application(Node const&, std::string_view) -> bool;
    auto parse_quic_outbound(Node&, std::string_view, QuicAppOutbound&) -> std::expected<void, std::string>;
    auto parse_snell_outbound(Node&, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto parse_shadowtls_outbound(Node&, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto http3_datagram_transport(Node const&, std::string_view) -> bool;
    auto parse_http3_tunnel(Node&, Http3TunnelPlan&) -> std::expected<void, std::string>;
    auto parse_ssh_outbound(Node&, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto parse_naive_outbound(Node&, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto parse_tcp_proxy_outbound(Node&, TcpProxyProtocol, TcpProxyOutbound&) -> std::expected<void, std::string>;

    // A partial provider manifest skips unrecognized entries. Recognized protocols
    // use the same parser and propagate the same errors as a complete configuration.
    [[gnu::cold, clang::minsize]] auto parse_physical_outbound(Node& node, std::string const& name, std::string_view type, Config& out,
                                 std::optional<std::string>& direct, std::optional<std::string>& block)
        -> std::expected<bool, std::string> {
        if (type == "direct" && !direct) {
            if (auto dial = parse_direct_dial(node, out); !dial) return std::unexpected(std::move(dial.error()));
            direct = name;
            return true;
        }
        if (type == "block" && !block && node.children.empty()) {
            block = name;
            return true;
        }
        // Build the protocol state in its final slot. Both callers discard a
        // failed parse, and an unrecognized type never creates a slot.
        auto append = [&](auto& entries, auto parse, auto... args) -> std::expected<bool, std::string> {
            auto& entry = entries.emplace_back();
            if (auto result = parse(node, args..., entry.config); !result) {
                entries.pop_back();
                return std::unexpected(std::move(result.error()));
            }
            entry.name = name;
            return true;
        };
        if (type == "vless") return append(out.tcp_proxy_outbounds, parse_stream_outbound, type);
        if (type == "shadowsocks") return append(out.tcp_proxy_outbounds, shadowsocks_outbound);
        if (type == "trojan" || type == "anytls")
            return append(out.tcp_proxy_outbounds, parse_password_tls_outbound, type);
        if (quic_application(node, type)) return append(out.quic_app_outbounds, parse_quic_outbound, type);
        if (type == "snell") return append(out.tcp_proxy_outbounds, parse_snell_outbound);
        if (type == "shadowtls") return append(out.tcp_proxy_outbounds, parse_shadowtls_outbound);
        if (http3_datagram_transport(node, type)) return append(out.masque_outbounds, parse_http3_tunnel);
        if (type == "ssh") return append(out.tcp_proxy_outbounds, parse_ssh_outbound);
        if (type == "naive") return append(out.tcp_proxy_outbounds, parse_naive_outbound);
        if (type == "socks5" || type == "http-connect" || type == "plugin") {
            auto protocol = type == "socks5" ? TcpProxyProtocol::socks5 :
                type == "plugin" ? TcpProxyProtocol::plugin : TcpProxyProtocol::http_connect;
            return append(out.tcp_proxy_outbounds, parse_tcp_proxy_outbound, protocol);
        }
        return false;
    }

    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_hostname(std::string_view) -> bool;
    auto validate_quic_ech(QuicEchOptions const&, std::string_view, bool) -> std::expected<void, std::string>;

    namespace {
        auto resolve_bootstrap(Config const& config, std::string_view kind, std::string_view host,
                               std::string const& resolver, std::optional<std::size_t>& index)
            -> std::expected<void, std::string> {
            if (!config.dns || !dns_hostname(host) || dns_ipv4(host))
                return error(kind, " domain-resolver requires DNS and a domain host");
            index = config.dns->resolver_index(resolver);
            if (!index)
                return error(kind, " domain-resolver references unknown DNS server or view: ", resolver);
            return {};
        }
    }


    [[gnu::cold, clang::minsize]] auto validate_outbounds(Config& config, std::span<std::uint8_t const> refs) -> std::expected<void, std::string> {
        std::size_t index = 2;
        std::string_view unused;
        config.visit_outbound_lists([&](auto const& entries, std::string_view kind) {
            auto range = refs.subspan(index, entries.size());
            if (std::ranges::contains(range, std::uint8_t{})) {
                unused = kind;
                return false;
            }
            index += entries.size();
            return true;
        });
        if (!unused.empty())
            return error(unused, (unused == "MASQUE" ? " outbound" : ""), " must be referenced by routing or a detour");

        auto bootstrap = [&](auto& value, std::string_view kind) -> std::expected<void, std::string> {
            if (!value.bootstrap_resolver) return {};
            return resolve_bootstrap(config, kind, value.host, *value.bootstrap_resolver, value.bootstrap_index);
        };
        auto ech = [&](auto const& tls) {
            return validate_quic_ech(tls.ech, tls.server_name, config.dns.has_value());
        };
        for (auto& entry : config.tcp_proxy_outbounds) {
            if (auto ok = bootstrap(entry.config, "TCP proxy"); !ok) return ok;
            if (entry.config.tls)
                if (auto ok = ech(*entry.config.tls); !ok) return ok;
        }
        for (auto& entry : config.quic_app_outbounds) {
            if (auto ok = bootstrap(entry.config, "QUIC"); !ok) return ok;
            if (auto ok = ech(entry.config); !ok) return ok;
        }
        for (auto& entry : config.masque_outbounds) {
            if (auto ok = ech(entry.config); !ok) return ok;
            if (auto ok = bootstrap(entry.config, "MASQUE"); !ok) return ok;
        }
        // Server endpoints and system Tailscale reserve names without becoming route targets.
        std::unordered_set<std::string_view> non_routable;
        for (auto& ep : config.endpoints) {
            if (!ep.is_routable() &&
                (config.physical_index.contains(ep.name) || !non_routable.insert(ep.name).second))
                return error("outbound and endpoint names must be unique");
            auto ok = std::visit([&](auto& value) -> std::expected<void, std::string> {
                using T = std::remove_cvref_t<decltype(value)>;
                if constexpr (requires { value.bootstrap_resolver; value.bootstrap_index; value.host; }) {
                    if (auto b = bootstrap(value, endpoint_kind_name(ep.kind)); !b) return b;
                } else if constexpr (std::same_as<T, TailscaleEndpoint> || std::same_as<T, PluginEndpoint>) {
                    if (value.bootstrap_resolver) {
                        auto kind = endpoint_kind_name(ep.kind);
                        if (!config.dns) return error(kind, " domain-resolver requires DNS");
                        value.bootstrap_index = config.dns->resolver_index(*value.bootstrap_resolver);
                        if (!value.bootstrap_index)
                            return error(kind, " domain-resolver references unknown DNS server or view: ", *value.bootstrap_resolver);
                    }
                }
                if constexpr (std::same_as<T, Http3ClientEndpoint>) return ech(value);
                return {};
            }, ep.config);
            if (!ok) return ok;
        }
        return {};
    }
}
