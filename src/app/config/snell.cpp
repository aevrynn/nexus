module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_dial_option(glaze::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_outbound_multiplex(glaze::KdlNode const&) -> std::expected<MultiplexConfig, std::string>;

    namespace {
        auto parse_snell_obfs_mode(std::string_view s) noexcept -> std::optional<SnellObfsMode> {
            if (s == "none") return SnellObfsMode::none;
            if (s == "http") return SnellObfsMode::http;
            if (s == "tls") return SnellObfsMode::tls;
            return {};
        }

        auto parse_snell_v6_mode(std::string_view s) noexcept -> std::optional<SnellV6Mode> {
            if (s == "default") return SnellV6Mode::default_shaped;
            if (s == "unshaped") return SnellV6Mode::unshaped;
            if (s == "unsafe-raw") return SnellV6Mode::unsafe_raw;
            return {};
        }
    }

    auto parse_snell_inbound(kdl::Node const& node) -> std::expected<InboundConfig, std::string> {
        using namespace config::kdl;
        auto name = argument(node);
        auto type = text_property(node, "type");
        if (!name || !valid_name(*name) || !type || *type != "snell" || node.properties.size() != 1)
            return error("invalid Snell inbound");
        SnellInbound cfg;
        bool listen = false, version_seen = false, window = false, replay_cap_seen = false, obfs_seen = false, mode_seen = false, users_seen = false;
        InboundConfig result{*name, 0, Inbound::snell};
        for (auto const& c : node.children) {
            if (c.name == "listen") {
                auto host = text_property(c, "host");
                auto v = property(c, "port");
                auto port = v ? integer(*v) : std::nullopt;
                if (listen || c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !host || !port || !*port || *port > 65535)
                    return error("invalid Snell listen");
                if (auto address = dns_ipv4(*host)) std::ranges::copy(*address, cfg.listen_address.begin());
                else if (auto address = dns_ipv6(*host)) { cfg.listen_address = *address; result.listen_ipv6 = true; }
                else return error("Snell listen host must be a numeric IP without a zone");
                cfg.listen_host = *host; result.port = static_cast<std::uint16_t>(*port); listen = true;
            } else if (c.name == "version") {
                auto v = integer(c);
                if (version_seen || !v || (*v != 5 && *v != 6))
                    return error("Snell inbound requires version 5 or 6");
                cfg.version = static_cast<std::uint8_t>(*v); version_seen = true;
            } else if (c.name == "psk-file") {
                auto v = scalar(c);
                if (!cfg.psk_file.empty() || !v || !absolute_path(*v)) return error("invalid Snell PSK file");
                cfg.psk_file = *v;
            } else if (c.name == "user-file" || c.name == "userkey-file") {
                auto v = scalar(c);
                if (cfg.user_file || !v || !absolute_path(*v)) return error("invalid Snell user file");
                cfg.user_file = *v;
            } else if (c.name == "users") {
                if (users_seen || c.tag || !c.arguments.empty() || !c.properties.empty() || c.children.empty())
                    return error("invalid Snell users block");
                std::unordered_set<std::string_view> seen_users;
                seen_users.reserve(c.children.size());
                for (auto const& u : c.children) {
                    if (u.name != "user") return error("invalid Snell user entry");
                    auto un = argument(u);
                    if (!un || !valid_name(*un) || !seen_users.insert(*un).second)
                        return error("invalid or duplicate Snell user name");
                    std::string uf;
                    if (auto pf = text_property(u, "user-file"); pf && u.properties.size() == 1 && u.children.empty()) {
                        if (!absolute_path(*pf)) return error("invalid Snell user-file");
                        uf = *pf;
                    } else if (auto pf2 = text_property(u, "userkey-file"); pf2 && u.properties.size() == 1 && u.children.empty()) {
                        if (!absolute_path(*pf2)) return error("invalid Snell user-file");
                        uf = *pf2;
                    } else if (u.properties.empty() && u.children.size() == 1 &&
                               (u.children[0].name == "user-file" || u.children[0].name == "userkey-file")) {
                        auto pf3 = scalar(u.children[0]);
                        if (!pf3 || !absolute_path(*pf3)) return error("invalid Snell user-file");
                        uf = *pf3;
                    } else return error("Snell user requires user-file");
                    cfg.users.push_back({*un, std::move(uf)});
                }
                users_seen = true;
            } else if (c.name == "replay-window-seconds") {
                auto v = integer(c);
                if (window || !v || !*v || *v > 86400) return error("invalid Snell replay window");
                cfg.replay_window_seconds = static_cast<std::uint32_t>(*v); window = true;
            } else if (c.name == "replay-cache-capacity") {
                auto v = integer(c);
                if (replay_cap_seen || !v || (*v > 0 && *v < 16) || *v > 2147483647)
                    return error("Snell replay-cache-capacity must be 0 (unlimited) or 16..2147483647");
                cfg.replay_cache_capacity = static_cast<std::size_t>(*v); replay_cap_seen = true;
            } else if (c.name == "obfs-mode" || c.name == "obfs") {
                auto v = scalar(c);
                auto m = v ? parse_snell_obfs_mode(*v) : std::nullopt;
                if (obfs_seen || !m) return error("Snell obfs-mode must be none, http, or tls");
                cfg.obfs_mode = *m;
                obfs_seen = true;
            } else if (c.name == "mode") {
                auto v = scalar(c);
                auto m = v ? parse_snell_v6_mode(*v) : std::nullopt;
                if (mode_seen || !m) return error("Snell v6 mode must be default, unshaped, or unsafe-raw");
                cfg.mode = *m; mode_seen = true;
            } else return error("unsupported Snell inbound field: " + c.name);
        }
        if (!listen || cfg.psk_file.empty()) return error("Snell inbound requires listen and psk-file");
        if (cfg.user_file && !cfg.users.empty()) return error("Snell inbound cannot combine user-file and users");
        if (cfg.version == 6 && obfs_seen) return error("Snell v6 does not support obfs-mode");
        if (cfg.version == 5 && mode_seen) return error("Snell mode requires version 6");
        result.snell = std::move(cfg);
        return result;
    }

    auto parse_snell_outbound(kdl::Node const& node) -> std::expected<SnellOutbound, std::string> {
        using namespace config::kdl;
        SnellOutbound out;
        bool server = false, version_seen = false, psk = false, timeout = false;
        bool obfs_seen = false, mode_seen = false, obfs_host = false, obfs_uri = false, reuse = false;
        for (auto const& c : node.children) {
            if (c.name == "server") {
                auto host = text_property(c, "host");
                auto v = property(c, "port");
                auto port = v ? integer(*v) : std::nullopt;
                if (server || c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !host || !endpoint_name(*host) || !port || !*port || *port > 65535)
                    return error("invalid Snell server");
                out.host = *host; out.port = static_cast<std::uint16_t>(*port); server = true;
            } else if (c.name == "version") {
                auto v = integer(c);
                if (version_seen || !v || (*v != 4 && *v != 6))
                    return error("Snell outbound requires version 4 or 6");
                out.version = static_cast<std::uint8_t>(*v); version_seen = true;
            } else if (c.name == "psk-file") {
                auto v = scalar(c);
                if (psk || !v || !absolute_path(*v)) return error("invalid Snell PSK file");
                out.psk_file = *v; psk = true;
            } else if (c.name == "user-file" || c.name == "userkey-file") {
                auto v = scalar(c);
                if (out.user_file || !v || !absolute_path(*v)) return error("invalid Snell user-file");
                out.user_file = *v;
            } else if (c.name == "detour") {
                auto v = scalar(c);
                if (out.detour || !v || !valid_name(*v)) return error("invalid Snell detour");
                out.detour = *v;
            } else if (c.name == "bootstrap-resolver" || c.name == "domain-resolver") {
                auto v = scalar(c);
                if (out.bootstrap_resolver || !v || !valid_name(*v)) return error("invalid Snell resolver");
                out.bootstrap_resolver = *v;
            } else if (c.name == "connect-timeout-ms") {
                auto v = connect_timeout(c);
                if (timeout || !v) return error("invalid Snell timeout");
                out.connect_timeout_ms = *v; timeout = true;
            } else if (c.name == "obfs-mode" || c.name == "obfs") {
                auto v = scalar(c);
                auto m = v ? parse_snell_obfs_mode(*v) : std::nullopt;
                if (obfs_seen || !m) return error("Snell obfs-mode must be none, http, or tls");
                out.obfs_mode = *m;
                obfs_seen = true;
            } else if (c.name == "mode") {
                auto v = scalar(c);
                auto m = v ? parse_snell_v6_mode(*v) : std::nullopt;
                if (mode_seen || !m) return error("Snell v6 mode must be default, unshaped, or unsafe-raw");
                out.mode = *m; mode_seen = true;
            } else if (c.name == "obfs-host") {
                auto v = scalar(c);
                if (obfs_host || !v || v->empty() || v->size() > 253 ||
                    !std::ranges::all_of(*v, [](unsigned char ch) { return ch > 32 && ch < 127; }))
                    return error("invalid Snell obfs host");
                out.obfs_host = *v; obfs_host = true;
            } else if (c.name == "obfs-uri") {
                auto v = scalar(c);
                if (obfs_uri || !v || v->empty() || v->size() > 1024 || v->front() != '/' ||
                    !std::ranges::all_of(*v, [](unsigned char ch) { return ch > 32 && ch < 127; }))
                    return error("invalid Snell obfs URI");
                out.obfs_uri = *v; obfs_uri = true;
            } else if (c.name == "reuse") {
                auto v = boolean(c);
                if (reuse || !v) return error("Snell reuse requires one boolean and cannot repeat");
                out.reuse = *v; reuse = true;
            } else if (c.name == "tcp-fast-open") {
                auto v = boolean(c);
                if (out.tcp_fast_open || !v) return error("tcp-fast-open requires one boolean and cannot repeat");
                out.tcp_fast_open = *v;
            } else if (c.name == "multiplex") {
                if (out.multiplex) return error("duplicate Snell multiplex");
                auto parsed = parse_outbound_multiplex(c);
                if (!parsed) return std::unexpected(parsed.error());
                out.multiplex = std::move(*parsed);
            } else {
                auto option = parse_tcp_dial_option(c, out.tcp_options);
                if (!option) return std::unexpected(option.error());
                if (!*option) return error("unsupported Snell outbound field: " + c.name);
            }
        }
        if (!server || !psk) return error("Snell outbound requires server and psk-file");
        if (out.version == 6 && (obfs_seen || obfs_host || obfs_uri))
            return error("Snell v6 does not support obfs options");
        if (out.version == 4 && mode_seen) return error("Snell mode requires version 6");
        if (obfs_uri && out.obfs_mode != SnellObfsMode::http) return error("Snell obfs-uri requires HTTP obfs");
        if (obfs_host && out.obfs_mode == SnellObfsMode::none) return error("Snell obfs-host requires http or tls obfs-mode");
        if (out.detour && out.tcp_fast_open) return error("tcp-fast-open belongs to the physical outbound, not a layered node");
        return out;
    }
}
