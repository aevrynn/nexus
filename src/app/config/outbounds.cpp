module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using kdl::Node;
    using kdl::error;
    auto parse_direct_dial(Node const&, Config&) -> std::expected<void, std::string>;
    auto parse_vless_outbound(Node const&, VlessOutbound&) -> std::expected<void, std::string>;
    auto shadowsocks_outbound(Node const&, ShadowsocksOutbound&) -> std::expected<void, std::string>;
    auto parse_trojan_outbound(Node const&, TrojanOutbound&) -> std::expected<void, std::string>;
    auto parse_anytls_outbound(Node const&, AnyTlsOutbound&) -> std::expected<void, std::string>;
    auto parse_hysteria2_outbound(Node const&, Hysteria2Outbound&) -> std::expected<void, std::string>;
    auto parse_snell_outbound(Node const&, SnellOutbound&) -> std::expected<void, std::string>;
    auto parse_shadowtls_outbound(Node const&, ShadowTlsOutbound&) -> std::expected<void, std::string>;
    auto parse_tuic_outbound(Node const&, TuicOutbound&) -> std::expected<void, std::string>;
    auto parse_masque_outbound(Node const&, MasqueOutbound&) -> std::expected<void, std::string>;
    auto parse_ssh_outbound(Node const&, SshOutbound&) -> std::expected<void, std::string>;
    auto parse_naive_outbound(Node const&, NaiveOutbound&) -> std::expected<void, std::string>;
    auto parse_tcp_proxy_outbound(Node const&, TcpProxyProtocol, TcpProxyOutbound&) -> std::expected<void, std::string>;

    // A partial provider manifest skips unrecognized entries. Recognized protocols
    // use the same parser and propagate the same errors as a complete configuration.
    [[gnu::cold]] auto parse_physical_outbound(Node const& node, std::string const& name, std::string_view type, Config& out,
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
        if (type == "vless") return append(out.vless_outbounds, parse_vless_outbound);
        if (type == "shadowsocks") return append(out.shadowsocks_outbounds, shadowsocks_outbound);
        if (type == "trojan") return append(out.trojan_outbounds, parse_trojan_outbound);
        if (type == "anytls") return append(out.anytls_outbounds, parse_anytls_outbound);
        if (type == "hysteria2") return append(out.hysteria2_outbounds, parse_hysteria2_outbound);
        if (type == "snell") return append(out.snell_outbounds, parse_snell_outbound);
        if (type == "shadowtls") return append(out.shadowtls_outbounds, parse_shadowtls_outbound);
        if (type == "tuic") return append(out.tuic_outbounds, parse_tuic_outbound);
        if (type == "masque") return append(out.masque_outbounds, parse_masque_outbound);
        if (type == "ssh") return append(out.ssh_outbounds, parse_ssh_outbound);
        if (type == "naive") return append(out.naive_outbounds, parse_naive_outbound);
        if (type == "socks5" || type == "http-connect") {
            auto protocol = type == "socks5" ? TcpProxyProtocol::socks5 : TcpProxyProtocol::http_connect;
            return append(out.tcp_proxy_outbounds, parse_tcp_proxy_outbound, protocol);
        }
        return false;
    }

    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_hostname(std::string_view) -> bool;
    auto validate_quic_ech(QuicEchOptions const&, std::string_view, bool) -> std::expected<void, std::string>;
    auto validate_proxy_providers(Config&) -> std::expected<void, std::string>;

    namespace {
        auto resolve_bootstrap(Config const& config, std::string_view kind, std::string_view host,
                               std::string const& resolver, std::optional<std::size_t>& index)
            -> std::expected<void, std::string> {
            if (!config.dns || !dns_hostname(host) || dns_ipv4(host))
                return error(std::string(kind) + " bootstrap-resolver requires DNS and a domain host");
            index = config.dns->resolver_index(resolver);
            if (!index)
                return error(std::string(kind) + " domain-resolver references unknown DNS server or view: " + resolver);
            return {};
        }
    }

    auto validate_hysteria2_detour(Config const&, std::string_view) -> std::expected<void, std::string>;

    [[gnu::cold]] auto validate_outbounds(Config& config, std::span<std::uint8_t const> refs) -> std::expected<void, std::string> {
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
            return error(std::string(unused) + (unused == "MASQUE" ? " outbound" : "") +
                         " must be referenced by routing or a detour");

        auto bootstrap = [&](auto& value, std::string_view kind) -> std::expected<void, std::string> {
            if (!value.bootstrap_resolver) return {};
            return resolve_bootstrap(config, kind, value.host, *value.bootstrap_resolver, value.bootstrap_index);
        };
        auto ech = [&](auto const& tls) {
            return validate_quic_ech(tls.ech, tls.server_name, config.dns.has_value());
        };
        auto password_tls = [&](PasswordTlsOutbound& value, std::string_view kind) -> std::expected<void, std::string> {
            if (auto ok = ech(value); !ok) return ok;
            return bootstrap(value, kind);
        };
        {
            std::unordered_map<std::string_view, utility::SharedString> interned_paths;
            auto intern_path = [&](utility::SharedString& path) {
                if (path.empty()) return;
                auto [it, added] = interned_paths.try_emplace(path.view(), path);
                if (!added) path = it->second;
            };
            for (auto& entry : config.vless_outbounds) {
                auto& value = entry.config;
                intern_path(value.uuid_file);
                intern_path(value.ca_file);
                if (auto ok = bootstrap(value, "vless"); !ok) return ok;
                if (auto ok = validate_quic_ech(value.effective_ech(), value.server_name, config.dns.has_value()); !ok)
                    return ok;
            }
        }
        for (auto& entry : config.shadowsocks_outbounds) {
            if (auto ok = bootstrap(entry.config, "shadowsocks"); !ok) return ok;
        }
        for (auto& entry : config.trojan_outbounds) {
            if (auto ok = password_tls(entry.config, "Trojan"); !ok) return ok;
        }
        for (auto& entry : config.anytls_outbounds) {
            if (auto ok = password_tls(entry.config.connection, "AnyTLS"); !ok) return ok;
        }
        for (auto& entry : config.hysteria2_outbounds) {
            auto& value = entry.config.connection;
            if (auto ok = password_tls(value, "Hysteria2"); !ok) return ok;
            if (value.detour)
                if (auto ok = validate_hysteria2_detour(config, *value.detour); !ok) return ok;
        }
        for (auto& entry : config.snell_outbounds) {
            if (auto ok = bootstrap(entry.config, "Snell"); !ok) return ok;
        }
        for (auto& entry : config.tcp_proxy_outbounds) {
            if (auto ok = bootstrap(entry.config, "TCP proxy"); !ok) return ok;
            if (entry.config.tls)
                if (auto ok = ech(*entry.config.tls); !ok) return ok;
        }
        for (auto& entry : config.shadowtls_outbounds) {
            if (auto ok = bootstrap(entry.config.connection, "ShadowTLS"); !ok) return ok;
        }
        for (auto& entry : config.tuic_outbounds) {
            if (auto ok = bootstrap(entry.config, "TUIC"); !ok) return ok;
            if (auto ok = ech(entry.config); !ok) return ok;
        }
        for (auto& entry : config.masque_outbounds) {
            if (auto ok = ech(entry.config); !ok) return ok;
            if (auto ok = bootstrap(entry.config, "MASQUE"); !ok) return ok;
        }
        for (auto& entry : config.ssh_outbounds) {
            if (auto ok = bootstrap(entry.config, "SSH"); !ok) return ok;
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
                } else if constexpr (std::same_as<T, TailscaleEndpoint>) {
                    if (value.bootstrap_resolver) {
                        if (!config.dns) return error("tailscale bootstrap-resolver requires DNS");
                        value.bootstrap_index = config.dns->resolver_index(*value.bootstrap_resolver);
                        if (!value.bootstrap_index)
                            return error("tailscale domain-resolver references unknown DNS server or view: " + *value.bootstrap_resolver);
                    }
                }
                if constexpr (std::same_as<T, MasqueClientEndpoint>) return ech(value);
                return {};
            }, ep.config);
            if (!ok) return ok;
        }
        for (auto& entry : config.naive_outbounds) {
            if (auto ok = bootstrap(entry.config, "NaiveProxy"); !ok) return ok;
            if (auto ok = ech(entry.config); !ok) return ok;
        }
        return validate_proxy_providers(config);
    }
}
