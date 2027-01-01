module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    namespace g = ::glaze;
    using namespace config::kdl;

    namespace {
        // Service schemas list strings, integers and flags in that order.
        // Read into the existing defaults, narrowing only after range checks.
        auto read_service_fields(std::span<Value const* const> fields,
                                 std::initializer_list<std::string*> strings,
                                 std::initializer_list<std::uint64_t*> numbers,
                                 std::initializer_list<bool*> flags = {}) -> bool {
            if (fields.size() != strings.size() + numbers.size() + flags.size()) return false;
            std::size_t i = 0;
            for (auto target : strings) {
                auto field = fields[i++];
                if (!field) continue;
                auto text = string(*field);
                if (!text || text->empty()) return false;
                *target = *text;
            }
            for (auto target : numbers) {
                auto field = fields[i++];
                if (!field) continue;
                auto number = integer(*field);
                if (!number) return false;
                *target = *number;
            }
            for (auto target : flags) {
                auto field = fields[i++];
                if (!field) continue;
                auto flag = field->tag ? nullptr : std::get_if<bool>(&field->data);
                if (!flag) return false;
                *target = *flag;
            }
            return true;
        }

        auto opt_u64_prop(g::KdlNode const& n, std::string_view key, std::uint64_t& out) -> std::expected<bool, std::string> {
            auto p = property(n, key);
            if (!p) return false;
            auto v = integer(*p);
            if (!v) return error(key, " must be an unsigned integer");
            out = *v;
            return true;
        }

        auto opt_str_prop(g::KdlNode const& n, std::string_view key, std::string& out) -> std::expected<bool, std::string> {
            auto p = property(n, key);
            if (!p) return false;
            auto v = string(*p);
            if (!v || v->empty()) return error(key, " must be a non-empty string");
            out = *v;
            return true;
        }

        auto opt_bool_prop(g::KdlNode const& n, std::string_view key, bool& out) -> std::expected<bool, std::string> {
            auto p = property(n, key);
            if (!p) return false;
            if (p->tag || !std::holds_alternative<bool>(p->data)) return error(key, " must be a boolean");
            out = std::get<bool>(p->data);
            return true;
        }
    }

    auto parse_memory_watchdog(g::KdlNode const& node) -> std::expected<MemoryWatchdogConfig, std::string> {
        MemoryWatchdogConfig cfg{};
        if (node.tag || !node.arguments.empty() || !node.children.empty())
            return error("memory-watchdog takes properties only");
        std::size_t expected = 0;
        for (auto [key, target] : {std::pair{"soft-mb", &cfg.soft_mb}, std::pair{"hard-mb", &cfg.hard_mb},
                 std::pair{"emergency-mb", &cfg.emergency_mb}}) {
            auto seen = opt_u64_prop(node, key, *target);
            if (!seen) return std::unexpected(std::move(seen.error()));
            if (*seen) { if (*target == 0) return error("watchdog MiB threshold must be > 0"); ++expected; }
        }
        std::uint64_t cd = cfg.cooldown_ms;
        auto cd_seen = opt_u64_prop(node, "cooldown-ms", cd);
        if (!cd_seen) return std::unexpected(std::move(cd_seen.error()));
        if (*cd_seen) {
            if (cd < 100 || cd > 600000) return error("watchdog cooldown-ms must be 100..600000");
            cfg.cooldown_ms = static_cast<std::uint32_t>(cd);
            ++expected;
        }
        if (node.properties.size() != expected || cfg.soft_mb > cfg.hard_mb || cfg.hard_mb > cfg.emergency_mb)
            return error("invalid memory-watchdog configuration");
        return cfg;
    }

    // Parse only the host-owned fields. The plugin receives the contents of
    // its options node through parse_plugin_spec, never these permissions.
    [[gnu::cold, clang::minsize]] static auto parse_service_http(Node const& node, PluginService& service)
        -> std::expected<void, std::string> {
        if (!service.control_http.empty()) return error("duplicate control-http mount");
        if (node.tag || !node.children.empty() || node.arguments.empty() || node.arguments.size() > 16)
            return error("control-http requires 1..16 path prefixes");
        auto users = opt_bool_prop(node, "users", service.users);
        if (!users) return std::unexpected(std::move(users.error()));
        if (node.properties.size() != std::size_t(*users))
            return error("unknown or duplicate control-http property");
        service.control_http.reserve(node.arguments.size());
        for (auto const& arg : node.arguments) {
            auto text = string(arg);
            if (!text) return error("control-http prefix must be a string");
            auto prefix = std::string_view(*text);
            if (prefix.ends_with('/')) prefix.remove_suffix(1);
            if (!PluginService::valid_prefix(prefix)) return error("invalid or reserved control-http prefix");
            service.control_http.emplace_back(prefix);
        }
        return {};
    }

    // All service blocks share a single HTTP listener and user directory.
    // Resolve these references after parsing so block order is immaterial.
    [[gnu::cold, clang::minsize]] auto validate_service_mounts(ServicesConfig const& services, bool http_listener)
        -> std::expected<void, std::string> {
        bool users = false;
        std::vector<std::string_view> prefixes;
        for (auto const& service : services.plugins) {
            if (service.control_http.empty()) continue;
            if (!http_listener) return error("control-http requires control http-listen");
            users |= service.users;
            for (auto const& prefix : service.control_http) {
                for (auto other : prefixes)
                    if (PluginService::matches(prefix, other) || PluginService::matches(other, prefix))
                        return error("duplicate or overlapping control-http prefixes");
                prefixes.emplace_back(prefix);
            }
        }
        if (users && !services.listener_users) return error("control-http users=#true requires listener-users");
        if (!users && services.listener_users) return error("listener-users requires a control-http service with users=#true");
        return {};
    }

    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    [[gnu::cold, clang::minsize]] auto parse_services_node(g::KdlNode& node, ServicesConfig& out) -> std::expected<void, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty())
            return error("services node takes no arguments or properties");
        for (auto& child : node.children) {
            if (child.name == "plugin") {
                auto name = argument(child);
                if (!name || !valid_name(*name) || !child.properties.empty() || (out.tor && *name == "tor") ||
                    std::ranges::find(out.plugins, *name, &PluginService::name) != out.plugins.end())
                    return error("invalid or duplicate service plugin name");
                PluginService service{.name = *name};
                for (auto const& field : child.children) {
                    if (field.name == "control-http") {
                        if (auto ok = parse_service_http(field, service); !ok) return ok;
                    } else if (!PluginSpec::is_field(field.name)) {
                        return error("unsupported service plugin field: ", field.name);
                    }
                }
                std::optional<PluginSpec> spec;
                if (auto ok = parse_plugin_spec(child, spec); !ok) return ok;
                service.spec = std::move(*spec);
                out.plugins.push_back(std::move(service));
            } else if (child.name == "memory-watchdog") {
                if (out.memory_watchdog) return error("duplicate memory-watchdog service");
                auto parsed = parse_memory_watchdog(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                out.memory_watchdog = std::move(*parsed);
            } else if (child.name == "listener-users") {
                if (out.listener_users || child.tag || !child.arguments.empty() || !child.children.empty())
                    return error("invalid or duplicate listener-users service");
                ListenerUsersConfig cfg;
                static constexpr std::string_view names[] = {"cache-path", "cache-save-interval-ms"};
                static constexpr PropertyIndex index{names};
                Value const* fields[std::size(names)];
                std::uint64_t interval = cfg.cache_save_interval_ms;
                if (!index.collect(child, fields) || !read_service_fields(fields, {&cfg.cache_path}, {&interval}) ||
                    (!cfg.cache_path.empty() && !absolute_path(cfg.cache_path)) ||
                    interval < 1000 || interval > 86400000)
                    return error("invalid listener-users cache path or save interval");
                cfg.cache_save_interval_ms = static_cast<std::uint32_t>(interval);
                out.listener_users = std::move(cfg);
            } else if (child.name == "sni-demux") {
                if (out.sni_demux || child.tag || !child.arguments.empty())
                    return error("invalid or duplicate sni-demux service");
                SniDemuxConfig cfg{};
                std::size_t expected = 0;
                auto h = opt_str_prop(child, "listen-host", cfg.listen_host);
                if (!h) return std::unexpected(std::move(h.error()));
                expected += *h;
                std::uint64_t lp = cfg.listen_port;
                auto p = opt_u64_prop(child, "listen-port", lp);
                if (!p) return std::unexpected(std::move(p.error()));
                if (*p) { if (!lp || lp > 65535) return error("invalid sni-demux listen-port"); cfg.listen_port = static_cast<std::uint16_t>(lp); ++expected; }
                auto fb = opt_str_prop(child, "fallback-upstream", cfg.fallback_upstream);
                if (!fb) return std::unexpected(std::move(fb.error()));
                expected += *fb;
                if (child.properties.size() != expected) return error("invalid sni-demux properties");
                for (auto const& r : child.children) {
                    auto pat = argument(r), up = text_property(r, "upstream"), alpn = text_property(r, "alpn");
                    if (r.name != "rule" || r.tag || !r.children.empty() || !pat || pat->empty() || !up || up->empty() ||
                        r.properties.size() != 1u + unsigned(bool(alpn)))
                        return error("invalid sni-demux rule");
                    cfg.rules.push_back({*pat, alpn ? *alpn : "", *up});
                }
                out.sni_demux = std::move(cfg);
            } else if (child.name == "acme") {
                if (out.acme || child.tag || !child.arguments.empty()) return error("invalid or duplicate acme service");
                AcmeServiceConfig cfg{};
                static constexpr std::string_view names[] = {
                    "directory-url", "email", "challenge", "state-dir", "http-listen-host", "tls-alpn-listen-host",
                    "ca-file", "dns01-provider", "dns01-api-token-file", "dns01-access-key-id-file",
                    "dns01-access-key-secret-file", "eab-kid", "eab-hmac-file", "key-type", "dns01-resolver",
                    "http-listen-port", "tls-alpn-listen-port", "renew-before-seconds", "check-interval-ms",
                    "dns01-propagation-timeout-ms", "dns01-poll-interval-ms"};
                static constexpr PropertyIndex index{names};
                Value const* fields[std::size(names)];
                auto valid = index.collect(child, fields);
                std::uint64_t hlp = cfg.http_listen_port, alp = cfg.tls_alpn_listen_port;
                std::uint64_t rbs = static_cast<std::uint64_t>(cfg.renew_before_seconds), cim = cfg.check_interval_ms;
                std::uint64_t dpt = cfg.dns01_propagation_timeout_ms, dpi = cfg.dns01_poll_interval_ms;
                if (!read_service_fields(fields,
                    {&cfg.directory_url, &cfg.email, &cfg.challenge, &cfg.state_dir, &cfg.http_listen_host, &cfg.tls_alpn_listen_host,
                     &cfg.ca_file, &cfg.dns01_provider, &cfg.dns01_api_token_file, &cfg.dns01_access_key_id_file,
                     &cfg.dns01_access_key_secret_file, &cfg.eab_kid, &cfg.eab_hmac_file, &cfg.key_type, &cfg.dns01_resolver},
                    {&hlp, &alp, &rbs, &cim, &dpt, &dpi}))
                    return error("invalid acme property");
                if (!valid || cfg.directory_url.empty() || cfg.state_dir.empty() ||
                    !absolute_path(cfg.state_dir) || (!cfg.ca_file.empty() && !absolute_path(cfg.ca_file)) ||
                    hlp > 65535 || alp > 65535 || !cim || dpt > 3600000 ||
                    (fields[index["dns01-poll-interval-ms"]] && (dpi < 100 || dpi > 60000)) ||
                    rbs > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                    return error("acme requires directory-url and valid ports/timers/paths");
                if (cfg.challenge != "http-01" && cfg.challenge != "tls-alpn-01" && cfg.challenge != "dns-01")
                    return error("invalid acme challenge type");
                if (cfg.key_type != "p256" && cfg.key_type != "p384")
                    return error("acme key-type must be p256 or p384");
                cfg.http_listen_port = static_cast<std::uint16_t>(hlp);
                cfg.tls_alpn_listen_port = static_cast<std::uint16_t>(alp);
                cfg.renew_before_seconds = static_cast<std::int64_t>(rbs);
                cfg.check_interval_ms = static_cast<std::uint32_t>(std::min<std::uint64_t>(cim, 86400000));
                cfg.dns01_propagation_timeout_ms = static_cast<std::uint32_t>(dpt);
                cfg.dns01_poll_interval_ms = static_cast<std::uint32_t>(dpi);
                for (auto const& d : child.children) {
                    auto val = scalar(d);
                    if (!val || val->empty()) return error("invalid acme child entry: ", d.name);
                    if (d.name == "domain") {
                        cfg.domains.push_back(*val);
                    } else if (d.name == "dns01-provider" && cfg.dns01_provider.empty()) {
                        cfg.dns01_provider = *val;
                    } else if (d.name == "dns01-api-token-file" && cfg.dns01_api_token_file.empty()) {
                        cfg.dns01_api_token_file = *val;
                    } else if (d.name == "dns01-access-key-id-file" && cfg.dns01_access_key_id_file.empty()) {
                        cfg.dns01_access_key_id_file = *val;
                    } else if (d.name == "dns01-access-key-secret-file" && cfg.dns01_access_key_secret_file.empty()) {
                        cfg.dns01_access_key_secret_file = *val;
                    } else if (d.name == "eab-kid" && cfg.eab_kid.empty()) {
                        cfg.eab_kid = *val;
                    } else if (d.name == "eab-hmac-file" && cfg.eab_hmac_file.empty()) {
                        cfg.eab_hmac_file = *val;
                    } else {
                        return error("invalid or duplicate acme entry: ", d.name);
                    }
                }
                if (cfg.domains.empty()) return error("acme requires at least one domain");
                if (!cfg.dns01_provider.empty()) {
                    if (cfg.challenge != "dns-01")
                        return error("acme dns01-provider requires challenge=\"dns-01\"");
                    if (cfg.dns01_provider != "file" && cfg.dns01_provider != "cloudflare" && cfg.dns01_provider != "alidns")
                        return error("acme dns01-provider must be file, cloudflare or alidns");
                }
                if (cfg.dns01_provider == "cloudflare") {
                    if (!absolute_path(cfg.dns01_api_token_file) || !cfg.dns01_access_key_id_file.empty() || !cfg.dns01_access_key_secret_file.empty())
                        return error("acme cloudflare dns01-provider requires absolute dns01-api-token-file");
                } else if (cfg.dns01_provider == "alidns") {
                    if (!absolute_path(cfg.dns01_access_key_id_file) || !absolute_path(cfg.dns01_access_key_secret_file) || !cfg.dns01_api_token_file.empty())
                        return error("acme alidns dns01-provider requires absolute dns01-access-key-id-file and dns01-access-key-secret-file");
                } else if (!cfg.dns01_api_token_file.empty() || !cfg.dns01_access_key_id_file.empty() || !cfg.dns01_access_key_secret_file.empty()) {
                    return error("acme dns01 credential files require dns01-provider cloudflare or alidns");
                }
                if (cfg.eab_kid.empty() != cfg.eab_hmac_file.empty())
                    return error("acme eab-kid and eab-hmac-file must be configured together");
                if (!cfg.eab_kid.empty()) {
                    bool ok_kid = cfg.eab_kid.size() <= 256 && std::ranges::none_of(cfg.eab_kid, [](unsigned char c) {
                        return c <= 0x20 || c >= 0x7f || c == '"' || c == '\\';
                    });
                    if (!ok_kid || !absolute_path(cfg.eab_hmac_file))
                        return error("invalid acme eab-kid or eab-hmac-file");
                }
                out.acme = std::move(cfg);
            } else if (child.name == "reverse-tunnel") {
                if (out.reverse_tunnel || child.tag || !child.arguments.empty() || !child.children.empty())
                    return error("invalid or duplicate reverse-tunnel service");
                ReverseTunnelServiceConfig cfg{};
                static constexpr std::string_view names[] = {
                    "token", "mode", "control-host", "expose-host", "target-host",
                    "max-streams", "heartbeat-timeout-ms", "control-port", "expose-port", "target-port"};
                static constexpr PropertyIndex index{names};
                Value const* fields[std::size(names)];
                auto valid = index.collect(child, fields);
                std::uint64_t ms = cfg.max_streams, hb = cfg.heartbeat_timeout_ms;
                std::uint64_t cp = cfg.control_port, ep = cfg.expose_port, tp = cfg.target_port;
                auto parsed = read_service_fields(fields,
                    {&cfg.token, &cfg.mode, &cfg.control_host, &cfg.expose_host, &cfg.target_host},
                    {&ms, &hb, &cp, &ep, &tp});
                if (cfg.token.empty()) return error("reverse-tunnel requires token");
                if (!parsed || !valid || !hb || hb > 86400000ULL ||
                    (cfg.mode != "server" && cfg.mode != "client") || cp > 65535 || ep > 65535 || tp > 65535)
                    return error("invalid reverse-tunnel properties");
                cfg.max_streams = static_cast<std::size_t>(ms);
                cfg.heartbeat_timeout_ms = static_cast<std::uint32_t>(hb);
                cfg.control_port = static_cast<std::uint16_t>(cp);
                cfg.expose_port = static_cast<std::uint16_t>(ep);
                cfg.target_port = static_cast<std::uint16_t>(tp);
                out.reverse_tunnel = std::move(cfg);
            } else if (child.name == "bridge") {
                if (out.bridge || child.tag || !child.arguments.empty() || !child.children.empty())
                    return error("invalid or duplicate bridge service");
                BridgeServiceConfig cfg{};
                std::size_t expected = 0;
                auto ti = opt_str_prop(child, "tun-interface", cfg.tun_interface);
                auto pi = opt_str_prop(child, "physical-interface", cfg.physical_interface);
                auto v4 = opt_bool_prop(child, "allow-ipv4", cfg.allow_ipv4);
                auto v6 = opt_bool_prop(child, "allow-ipv6", cfg.allow_ipv6);
                auto ll = opt_bool_prop(child, "drop-link-local", cfg.drop_link_local);
                std::uint64_t mtu = cfg.mtu;
                auto mp = opt_u64_prop(child, "mtu", mtu);
                if (!ti || !pi || !v4 || !v6 || !ll || !mp) return error("invalid bridge property");
                expected += *ti + *pi + *v4 + *v6 + *ll + *mp;
                if (*mp && (mtu < 576 || mtu > 65535)) return error("invalid bridge mtu");
                cfg.mtu = static_cast<std::uint16_t>(mtu);
                if (child.properties.size() != expected) return error("unsupported bridge property");
                out.bridge = std::move(cfg);
            } else if (child.name == "tor") {
                if (out.tor || child.tag || !child.arguments.empty() || !child.children.empty() ||
                    std::ranges::find(out.plugins, child.name, &PluginService::name) != out.plugins.end())
                    return error("invalid or duplicate tor service");
                TorServiceConfig cfg{};
                static constexpr std::string_view names[] = {
                    "socks-host", "control-host", "control-password", "cookie-hex",
                    "socks-port", "control-port", "isolate-streams", "allow-remote-socks"};
                static constexpr PropertyIndex index{names};
                Value const* fields[std::size(names)];
                auto valid = index.collect(child, fields);
                std::uint64_t sp = cfg.socks_port, cp = cfg.control_port;
                if (!read_service_fields(fields,
                    {&cfg.socks_host, &cfg.control_host, &cfg.control_password, &cfg.cookie_hex},
                    {&sp, &cp}, {&cfg.isolate_streams, &cfg.allow_remote_socks})) return error("invalid tor property");
                if (!sp || sp > 65535 || !cp || cp > 65535 || !valid)
                    return error("invalid tor service configuration");
                cfg.socks_port = static_cast<std::uint16_t>(sp);
                cfg.control_port = static_cast<std::uint16_t>(cp);
                out.tor = std::move(cfg);
            } else if (child.name == "derp-server") {
                if (std::ranges::find(out.plugins, child.name, &PluginService::name) != out.plugins.end())
                    return error("duplicate service: ", child.name);
                // The bundled spelling is shorthand for a service role with
                // this complete node as its structured options document.
                g::KdlDocument options;
                options.push_back(std::move(child));
                out.plugins.push_back({"derp-server", {.library = "builtin:derp", .structured_options = std::move(options)}});
            } else {
                return error("unsupported service node: ", child.name);
            }
        }
        return {};
    }
}
