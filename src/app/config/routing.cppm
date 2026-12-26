// Routing KDL parser and outbound reference check module for config.
export module config.routing;
import std;
import glaze;
import config;
import config.kdl_common;
import config.rule_set_parse;
import platform.ip_address;
import platform.socket_options;
import rules;
import rules.kdl_predicate;

export namespace config::routing_detail {
    using namespace config::kdl;

    [[nodiscard]] inline auto udp_only_protocol(std::string_view name) noexcept -> bool {
        using enum rules::Protocol;
        auto protocol = rules::parse_protocol(name);
        return protocol == quic || protocol == stun || protocol == dtls || protocol == ntp ||
               protocol == wireguard || protocol == tailscale_disco;
    }

    struct NamedRouteFile { std::string name; BlockRules file; };
    struct PendingOrderedTcpRule {
        std::optional<std::string> set, outbound;
        OrderedTcpAction action; OrderedTcpDomain domain;
        bool ip_cidr_match_source; std::uint32_t connect_timeout_ms; bool route_only;
        rules::RuleSet predicates;
        rules::RejectMethod reject_method = rules::RejectMethod::default_rst;
        bool reject_no_drop = false, tls_record_fragment = false;
        std::uint16_t tls_fragment_min = 0, tls_fragment_max = 0;
        std::array<std::uint8_t, 64> tcp_prefix{}; std::uint8_t tcp_prefix_len = 0;
        std::uint32_t udp_timeout_ms = 0; bool udp_adaptive_timeout = false;
        std::optional<std::string> override_address{}; std::uint16_t override_port = 0;
        std::uint32_t tls_fragment_fallback_delay_ms = 0, fallback_delay_ms = 0;
        OrderedTcpActionExtra extra{};
    };
    struct PendingOrderedTcp {
        std::uint32_t timeout; bool skip; bool udp; std::vector<PendingOrderedTcpRule> rules;
        std::uint32_t max_packets = 16, max_bytes = 65535, max_flows = 0;
        std::optional<std::vector<std::uint16_t>> skip_ports{};
    };
    struct Route {
        std::vector<NamedRouteFile> files;
        std::optional<std::string> default_outbound;
        std::optional<std::string> global_outbound;
        std::optional<std::string> default_http_client;
        std::optional<PendingOrderedTcp> ordered_tcp;
        RoutingDefaults defaults{};
    };

    inline auto referenced_outbound_set(Config const& config, Route const& route) -> std::unordered_set<std::string_view> {
        std::unordered_set<std::string_view> refs;
        std::size_t est = config.http_clients.size() + 2;
        for (auto const& sel : config.selectors) est += sel.members.size();
        refs.reserve(est);
        auto add_detour = [&](auto const& list) {
            for (auto const& e : list) if (e.config.detour) refs.insert(*e.config.detour);
        };
        auto add_conn_detour = [&](auto const& list) {
            for (auto const& e : list) if (e.config.connection.detour) refs.insert(*e.config.connection.detour);
        };
        for (auto const& hc : config.http_clients) refs.insert(hc.outbound);
        if (config.dns) for (auto const& s : config.dns->servers) if (s.upstream && s.upstream->detour) refs.insert(*s.upstream->detour);
        if (route.default_outbound) refs.insert(*route.default_outbound);
        if (route.global_outbound) refs.insert(*route.global_outbound);
        if (route.ordered_tcp) for (auto const& r : route.ordered_tcp->rules) if (r.outbound) refs.insert(*r.outbound);
        for (auto const& sel : config.selectors) for (auto const& m : sel.members) refs.insert(m);
        add_detour(config.vless_outbounds); add_detour(config.shadowsocks_outbounds); add_detour(config.trojan_outbounds);
        add_conn_detour(config.anytls_outbounds); add_conn_detour(config.hysteria2_outbounds); add_detour(config.snell_outbounds);
        add_conn_detour(config.shadowtls_outbounds); add_detour(config.tuic_outbounds); add_detour(config.masque_outbounds);
        add_detour(config.ssh_outbounds); add_detour(config.naive_outbounds); add_detour(config.tcp_proxy_outbounds);
        for (auto const& ep : config.endpoints) std::visit([&](auto const& c) {
            if constexpr (requires { c.detour; }) if (c.detour) refs.insert(*c.detour);
        }, ep.config);
        return refs;
    }

    inline auto valid_fakeip_routing(Config const& config, Route const& route) -> std::expected<void, std::string> {
        if (config.dns && config.dns->fakeip) {
            if (std::ranges::any_of(config.inbounds, [](auto const& inbound) {
                return inbound.type != Inbound::socks5 && inbound.type != Inbound::mixed && inbound.type != Inbound::http &&
                    inbound.type != Inbound::naive && inbound.type != Inbound::redirect &&
                    inbound.type != Inbound::tproxy &&
                    !(inbound.tun && inbound.tun->udp_mapping != UdpNatBehavior::endpoint_independent);
            })) return error("fake-ip requires SOCKS5, Mixed, HTTP, REDIRECT, TPROXY or routed TUN with endpoint-dependent UDP");
        } else if (route.ordered_tcp && std::ranges::any_of(route.ordered_tcp->rules, [](auto const& rule) {
            return rule.domain == OrderedTcpDomain::fakeip;
        })) return error("fakeip domain-source requires DNS fake-ip configuration");
        if (route.ordered_tcp && std::ranges::any_of(route.ordered_tcp->rules, [](auto const& rule) {
            return rule.domain == OrderedTcpDomain::reverse_dns;
        }) && (!config.dns || !config.dns->reverse_mapping))
            return error("reverse domain-source requires DNS reverse-mapping configuration");
        return {};
    }

    inline auto routing(Node const& node) -> std::expected<Route, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty())
            return error("routing takes no arguments or properties");
        Route route;
        bool auto_detect_seen = false, default_iface_seen = false, default_mark_seen = false;
        bool default_resolver_seen = false, default_strategy_seen = false, default_net_type_seen = false;
        bool find_process_seen = false, rulesets_seen = false;
        auto parse_net_type = [](std::string_view name) noexcept -> std::optional<platform::network::Type> {
            using enum platform::network::Type;
            if (name == "ethernet") return ethernet; if (name == "wifi") return wifi;
            if (name == "cellular") return cellular; if (name == "vpn") return vpn;
            if (name == "other") return other; return {};
        };
        for (auto const& child : node.children) {
            if (child.name == "auto-detect-interface" || child.name == "find-process") {
                auto flag = boolean(child);
                auto& seen = child.name == "auto-detect-interface" ? auto_detect_seen : find_process_seen;
                if (seen || !flag) return error("invalid or duplicate routing " + child.name);
                if (child.name == "auto-detect-interface") route.defaults.auto_detect_interface = *flag;
                else route.defaults.find_process = *flag;
                seen = true;
            } else if (child.name == "default-interface") {
                auto value = scalar(child);
                platform::SocketBinding validator;
                if (default_iface_seen || !value || value->empty() || value->size() >= validator.bind_interface.size() || value->contains('\0'))
                    return error("invalid or duplicate routing default-interface");
                std::ranges::copy(*value, validator.bind_interface.begin());
                if (validator.interface_name() != *value || !validator.valid())
                    return error("invalid routing default-interface name");
                route.defaults.default_interface = *value;
                default_iface_seen = true;
            } else if (child.name == "default-mark") {
                auto value = integer(child);
                if (default_mark_seen || !value || *value > std::numeric_limits<std::uint32_t>::max())
                    return error("invalid or duplicate routing default-mark");
                route.defaults.default_mark = static_cast<std::uint32_t>(*value);
                default_mark_seen = true;
            } else if (child.name == "default-domain-resolver") {
                auto value = scalar(child);
                if (default_resolver_seen || !value || !valid_name(*value))
                    return error("invalid or duplicate routing default-domain-resolver");
                route.defaults.default_domain_resolver = *value;
                default_resolver_seen = true;
            } else if (child.name == "default-network-type") {
                auto value = scalar(child);
                auto parsed = value ? parse_net_type(*value) : std::nullopt;
                if (default_net_type_seen || !parsed)
                    return error("invalid or duplicate routing default-network-type");
                route.defaults.default_network_type = *parsed;
                default_net_type_seen = true;
            } else if (child.name == "default-network-strategy") {
                auto value = argument(child);
                auto fb_prop = text_property(child, "fallback");
                auto delay_prop = property(child, "fallback-delay-ms");
                auto delay_val = delay_prop ? integer(*delay_prop) : std::nullopt;
                std::size_t expected_props = std::size_t{bool(fb_prop)} + bool(delay_prop);
                if (default_strategy_seen || !value || !child.children.empty() || child.properties.size() != expected_props)
                    return error("invalid or duplicate routing default-network-strategy");
                using enum platform::network::Strategy;
                platform::network::Strategy strat;
                if (*value == "require") strat = require;
                else if (*value == "prefer") strat = prefer;
                else if (*value == "fallback") strat = fallback;
                else if (*value == "hybrid") strat = hybrid;
                else return error("routing default-network-strategy must be require, prefer, fallback or hybrid");
                std::optional<platform::network::Type> fb_type;
                if (fb_prop) {
                    fb_type = parse_net_type(*fb_prop);
                    if (!fb_type || strat == require) return error("invalid routing default-network-strategy fallback");
                }
                if (delay_prop && (!delay_val || *delay_val > 60000 || (strat != hybrid && !*delay_val)))
                    return error("invalid routing default-network-strategy fallback-delay-ms");
                auto delay = delay_val ? std::chrono::milliseconds(*delay_val) :
                    (strat == hybrid ? std::chrono::milliseconds(0) :
                     strat == fallback ? std::chrono::milliseconds(500) : std::chrono::milliseconds(300));
                route.defaults.default_network_strategy = platform::network::Policy{
                    strat, route.defaults.default_network_type.value_or(platform::network::Type::ethernet),
                    fb_type, {}, delay};
                default_strategy_seen = true;
            } else if (child.name == "rulesets") {
                if (rulesets_seen || child.tag || !child.arguments.empty() || !child.properties.empty())
                    return error("invalid or duplicate rulesets block");
                rulesets_seen = true;
                for (auto const& item : child.children) {
                    if (item.tag || !item.arguments.empty()) return error("invalid rule-set entry");
                    auto parsed = parse_rule_set_entry(item, item.name);
                    if (!parsed ||
                        std::ranges::any_of(route.files, [&](auto const& file) { return file.name == parsed->first; }))
                        return error(parsed ? "duplicate rule-set entry" : parsed.error());
                    route.files.push_back({std::move(parsed->first), std::move(parsed->second)});
                }
            } else if (child.name == "default-http-client") {
                auto value = scalar(child);
                if (route.default_http_client || !value || !valid_name(*value))
                    return error("invalid or duplicate default-http-client");
                route.default_http_client = *value;
            } else if (child.name == "rules") {
                if (route.ordered_tcp) return error("invalid routing rules options");
                auto opts = parse_rules_block_options(child);
                if (!opts) return std::unexpected(std::move(opts.error()));
                PendingOrderedTcp program{opts->timeout, opts->skip, opts->udp, {},
                    opts->max_packets, opts->max_bytes, opts->max_flows, std::move(opts->skip_ports)};
                for (auto const& item : child.children) {
                    std::size_t predicate_count = 0;
                    auto action = text_property(item, "action"), set = text_property(item, "rule-set"),
                         outbound = text_property(item, "outbound"), source = text_property(item, "domain-source");
                    auto timeout_value = property(item, "connect-timeout-ms"), ip_source_value = property(item, "ip-cidr-match-source"),
                         route_only_value = property(item, "route-only"), no_drop_val = property(item, "no-drop"),
                         frag_val = property(item, "tls-record-fragment"), fmin_val = property(item, "tls-fragment-min"),
                         fmax_val = property(item, "tls-fragment-max"), udp_to_val = property(item, "udp-timeout-ms"),
                         udp_ad_val = property(item, "udp-adaptive-timeout"), ov_port_val = property(item, "override-port"),
                         fdelay_val = property(item, "tls-fragment-fallback-delay-ms"), fb_delay_val = property(item, "fallback-delay"),
                         strat_val = property(item, "strategy"), srv_val = property(item, "server"),
                         dcache_val = property(item, "disable-cache"), rttl_val = property(item, "rewrite-ttl"),
                         csub_val = property(item, "client-subnet"), sniffer_val = property(item, "sniffer"),
                         ovdest_val = property(item, "override-destination"), sniffto_val = property(item, "sniff-timeout-ms"),
                         udpunmap_val = property(item, "udp-disable-domain-unmapping");
                    auto method_prop = text_property(item, "method"), prefix_prop = text_property(item, "tcp-prefix"),
                         ov_addr = text_property(item, "override-address");
                    auto connect_timeout = timeout_value ? integer(*timeout_value) : std::nullopt;
                    auto fmin = fmin_val ? integer(*fmin_val) : std::nullopt, fmax = fmax_val ? integer(*fmax_val) : std::nullopt;
                    auto udp_to = udp_to_val ? integer(*udp_to_val) : std::nullopt, ov_port = ov_port_val ? integer(*ov_port_val) : std::nullopt;
                    auto fdelay = fdelay_val ? integer(*fdelay_val) : std::nullopt;
                    auto as_bool_ptr = [](Value const* v) noexcept { return v && !v->tag ? std::get_if<bool>(&v->data) : nullptr; };
                    auto ip_source = as_bool_ptr(ip_source_value), no_drop_flag = as_bool_ptr(no_drop_val),
                         frag_flag = as_bool_ptr(frag_val), udp_ad_flag = as_bool_ptr(udp_ad_val);
                    auto property_action = bool(action);
                    auto expected_props = property_action + bool(set) + bool(outbound) + bool(source) + bool(ip_source_value) +
                        bool(timeout_value) + bool(route_only_value) + bool(method_prop) + bool(no_drop_val) + bool(frag_val) +
                        bool(fmin_val) + bool(fmax_val) + bool(prefix_prop) + bool(udp_to_val) + bool(udp_ad_val) +
                        bool(ov_addr) + bool(ov_port_val) + bool(fdelay_val) + bool(fb_delay_val) +
                        bool(strat_val) + bool(srv_val) + bool(dcache_val) + bool(rttl_val) + bool(csub_val) +
                        bool(sniffer_val) + bool(ovdest_val) + bool(sniffto_val) + bool(udpunmap_val);
                    if (item.name != "-" || item.tag || !item.arguments.empty() ||
                        item.properties.size() != expected_props ||
                        (ip_source_value && (!ip_source || !set)) || (no_drop_val && !no_drop_flag) ||
                        (frag_val && !frag_flag) || (udp_ad_val && !udp_ad_flag))
                        return error("invalid routing rule");
                    rules::RuleSet predicates{.version = 2};
                    for (auto const& operand : item.children) {
                        auto predicate = rules::decode_kdl_predicate(operand, 1, predicate_count);
                        if (!predicate) return error(std::move(predicate.error().message));
                        predicates.rules.push_back(std::move(*predicate));
                    }
                    if (!action || (set && !predicates.rules.empty()))
                        return error("routing rule requires one action and one predicate form");
                    if (predicates.rules.size() > 1) {
                        auto operands = std::move(predicates.rules);
                        predicates.rules = {{"and", {}, std::move(operands)}};
                    }
                    auto normalized = rules::normalize_set(std::move(predicates));
                    if (!normalized) return error(std::move(normalized.error().message));
                    OrderedTcpAction kind;
                    if (*action == "sniff") kind = OrderedTcpAction::sniff;
                    else if (*action == "resolve") kind = OrderedTcpAction::resolve;
                    else if (*action == "route") kind = OrderedTcpAction::route;
                    else if (*action == "bypass") kind = OrderedTcpAction::bypass;
                    else if (*action == "reject") kind = OrderedTcpAction::reject;
                    else if (*action == "route-options") kind = OrderedTcpAction::route_options;
                    else if (*action == "hijack-dns") kind = OrderedTcpAction::hijack_dns;
                    else return error("unsupported routing rule action");
                    if ((set && !valid_name(*set)) || (outbound && !valid_name(*outbound)) ||
                        (!outbound && kind == OrderedTcpAction::route) ||
                        (outbound && kind != OrderedTcpAction::route && kind != OrderedTcpAction::bypass))
                        return error("invalid routing rule target");
                    auto route_only = as_bool_ptr(route_only_value);
                    if (route_only_value && (!route_only || kind != OrderedTcpAction::resolve)) return error("route-only requires a boolean resolve option");
                    auto reject_method = rules::RejectMethod::default_rst;
                    if (method_prop) {
                        if (kind != OrderedTcpAction::reject || (*method_prop != "default" && *method_prop != "drop"))
                            return error("reject method must be default or drop on a reject rule");
                        reject_method = *method_prop == "drop" ? rules::RejectMethod::drop : rules::RejectMethod::default_rst;
                    }
                    if (no_drop_val && kind != OrderedTcpAction::reject) return error("no-drop requires a reject rule");
                    bool tls_frag = frag_flag && *frag_flag;
                    std::uint16_t frag_min = 0, frag_max = 0;
                    if (fmin_val || fmax_val) {
                        if (!tls_frag || !fmin || !fmax || !*fmin || *fmin > *fmax || *fmax > 16384) return error("invalid tls-fragment-min/max range");
                        frag_min = static_cast<std::uint16_t>(*fmin); frag_max = static_cast<std::uint16_t>(*fmax);
                    } else if (tls_frag) { frag_min = 16; frag_max = 64; }
                    if (fdelay_val && (!tls_frag || !fdelay || !*fdelay || *fdelay > 10000)) return error("tls-fragment-fallback-delay-ms must be 1..10000 with tls-record-fragment=true");
                    if (ov_addr && (ov_addr->empty() || (!platform::parse_ip_address(*ov_addr) && !rules::valid_domain(*ov_addr)))) return error("override-address must be a valid IP or domain");
                    if (ov_port_val && (!ov_port || !*ov_port || *ov_port > 65535)) return error("override-port must be 1..65535");
                    std::array<std::uint8_t, 64> tcp_prefix{};
                    std::uint8_t tcp_prefix_len = 0;
                    if (prefix_prop) {
                        auto parsed_len = parse_hex_bytes(*prefix_prop, tcp_prefix);
                        if (!parsed_len) return error("tcp-prefix requires valid hex bytes up to 64 bytes");
                        tcp_prefix_len = static_cast<std::uint8_t>(*parsed_len);
                    }
                    std::uint32_t fb_delay_ms = 0;
                    if (fb_delay_val) {
                        auto s = string(*fb_delay_val);
                        auto parsed_ms = s ? parse_duration_ms(*s) : std::nullopt;
                        if (!parsed_ms || *parsed_ms > 60000) return error("fallback-delay must be a duration string <= 60s");
                        fb_delay_ms = *parsed_ms;
                    }
                    bool has_evasion = tls_frag || tcp_prefix_len > 0, has_override = bool(ov_addr) || bool(ov_port_val) || fb_delay_ms > 0;
                    bool udp_adaptive = udp_ad_flag && *udp_ad_flag;
                    if (udp_to_val && (!udp_to || *udp_to < 1000 || *udp_to > 3600000)) return error("udp-timeout-ms must be 1000..3600000");
                    OrderedTcpActionExtra extra;
                    if (strat_val || srv_val || dcache_val || rttl_val || csub_val) {
                        if (kind != OrderedTcpAction::resolve) return error("resolve options require a resolve action");
                        if (strat_val) { auto s = string(*strat_val); extra.resolve_strategy = s ? rules::parse_dns_rule_strategy(*s) : std::nullopt; if (!extra.resolve_strategy) return error("invalid resolve strategy"); }
                        if (srv_val) { auto s = string(*srv_val); if (!s || !valid_name(*s)) return error("invalid resolve server"); extra.resolve_server_name = *s; }
                        if (dcache_val) { auto b = as_bool_ptr(dcache_val); if (!b) return error("resolve disable-cache requires a boolean"); extra.resolve_disable_cache = *b; }
                        if (rttl_val) { auto v = integer(*rttl_val); if (!v || *v > 0xffffffffu) return error("invalid resolve rewrite-ttl"); extra.resolve_rewrite_ttl = static_cast<std::uint32_t>(*v); }
                        if (csub_val) {
                            auto s = string(*csub_val); if (!s) return error("invalid resolve client-subnet");
                            auto slash = s->find('/');
                            auto parsed_ip = platform::parse_ip_address(s->substr(0, slash));
                            if (!parsed_ip) return error("invalid resolve client-subnet IP");
                            unsigned bits = parsed_ip->size * 8u;
                            if (slash != std::string::npos) {
                                auto rem = std::string_view(*s).substr(slash + 1);
                                auto [end, ec] = std::from_chars(rem.data(), rem.data() + rem.size(), bits);
                                if (rem.empty() || ec != std::errc{} || end != rem.data() + rem.size() || bits > parsed_ip->size * 8u) return error("invalid resolve client-subnet prefix");
                            }
                            rules::SubnetPrefix sp{.address = parsed_ip->bytes, .size = parsed_ip->size, .bits = static_cast<std::uint8_t>(bits)};
                            auto whole = bits / 8, rem_bits = bits % 8;
                            if (rem_bits) sp.address[whole++] &= static_cast<std::uint8_t>(0xffu << (8 - rem_bits));
                            std::fill(sp.address.begin() + whole, sp.address.end(), 0);
                            extra.resolve_client_subnet = sp;
                        }
                    }
                    if (sniffer_val || ovdest_val || sniffto_val) {
                        if (kind != OrderedTcpAction::sniff) return error("sniff options require a sniff action");
                        if (sniffer_val) { auto s = string(*sniffer_val); auto mask = s ? rules::parse_protocol_list(*s) : std::nullopt; if (!mask || !*mask) return error("invalid sniff sniffer list"); extra.sniff_protocols = *mask; }
                        if (ovdest_val) { auto b = as_bool_ptr(ovdest_val); if (!b) return error("sniff override-destination requires a boolean"); extra.sniff_override_destination = *b; }
                        if (sniffto_val) { auto v = integer(*sniffto_val); if (!v || !*v || *v > 10000) return error("sniff-timeout-ms must be 1..10000"); extra.sniff_timeout_ms = static_cast<std::uint32_t>(*v); }
                    }
                    if (udpunmap_val) { auto b = as_bool_ptr(udpunmap_val); if (!b) return error("udp-disable-domain-unmapping requires a boolean"); extra.udp_disable_domain_unmapping = *b; }
                    bool has_udp_opt = bool(udp_to_val) || udp_adaptive || bool(udpunmap_val);
                    auto permits_timeout = kind == OrderedTcpAction::route_options || kind == OrderedTcpAction::route ||
                        kind == OrderedTcpAction::bypass;
                    if ((has_evasion || has_udp_opt || has_override) && kind != OrderedTcpAction::route_options &&
                        kind != OrderedTcpAction::route && kind != OrderedTcpAction::bypass)
                        return error("route options require route-options, route or bypass");
                    if ((kind == OrderedTcpAction::route_options && !timeout_value && !has_evasion && !has_udp_opt && !has_override) ||
                        (timeout_value && (!permits_timeout || !connect_timeout || !*connect_timeout || *connect_timeout > 3600000)))
                        return error("invalid route connection timeout");
                    auto domain = OrderedTcpDomain::explicit_target;
                    if (source) {
                        if (!set && normalized->rules.empty()) return error("domain-source requires a predicate");
                        if (*source == "explicit") domain = OrderedTcpDomain::explicit_target;
                        else if (*source == "fakeip") domain = OrderedTcpDomain::fakeip;
                        else if (*source == "reverse") domain = OrderedTcpDomain::reverse_dns;
                        else if (*source == "sniffed") domain = OrderedTcpDomain::sniffed;
                        else return error("invalid routing rule domain-source");
                    }
                    program.rules.push_back({set ? std::optional(*set) : std::nullopt,
                        outbound ? std::optional(*outbound) : std::nullopt, kind, domain, ip_source && *ip_source,
                        static_cast<std::uint32_t>(connect_timeout.value_or(0)), route_only && *route_only,
                        std::move(*normalized), reject_method, no_drop_flag && *no_drop_flag, tls_frag, frag_min, frag_max,
                        tcp_prefix, tcp_prefix_len, static_cast<std::uint32_t>(udp_to.value_or(0)), udp_adaptive,
                        ov_addr ? std::optional(*ov_addr) : std::nullopt, static_cast<std::uint16_t>(ov_port.value_or(0)),
                        static_cast<std::uint32_t>(fdelay.value_or(0)), fb_delay_ms, std::move(extra)});
                }
                route.ordered_tcp = std::move(program);
            } else if (child.name == "final") {
                auto value = scalar(child);
                if (route.default_outbound || !value || !valid_name(*value))
                    return error("one routing final is required");
                route.default_outbound = *value;
            } else if (child.name == "global-outbound") {
                auto value = scalar(child);
                if (route.global_outbound || !value || !valid_name(*value))
                    return error("invalid or duplicate routing global-outbound");
                route.global_outbound = *value;
            } else return error("unsupported routing node: " + child.name);
        }
        if (route.defaults.default_network_strategy && route.defaults.default_network_type) {
            route.defaults.default_network_strategy->preferred = *route.defaults.default_network_type;
            if (route.defaults.default_network_strategy->fallback == route.defaults.default_network_strategy->preferred)
                return error("outbounds network-type cannot equal network-strategy fallback");
        }
        if (!route.default_outbound) return error("routing requires final");
        if (route.ordered_tcp) {
            struct TcpDom { bool ct = true, cf = true; };
            enum class Visit : std::uint8_t { unvisited, visiting, done };
            struct Memo { Visit state = Visit::unvisited; TcpDom dom{}; };
            std::unordered_map<std::string_view, std::size_t> file_index;
            file_index.reserve(route.files.size());
            for (std::size_t i = 0; i < route.files.size(); ++i) file_index.emplace(route.files[i].name, i);
            std::vector<Memo> memo(route.files.size());
            std::size_t budget = rules::max_program_nodes;
            auto eval_node = [&](this auto const& self, rules::Rule const& r, auto&& on_set) -> TcpDom {
                if (!budget) return {true, true}; --budget;
                if (r.type == "network") return r.value == "tcp" ? TcpDom{true, false} : TcpDom{false, true};
                if (r.type == "protocol")
                    return udp_only_protocol(r.value) ? TcpDom{false, true} : TcpDom{true, true};
                if (r.type == "not" && r.children.size() == 1) { auto c = self(r.children[0], on_set); return {c.cf, c.ct}; }
                if (r.type == "and" || r.type == "or") {
                    bool const is_and = r.type == "and"; TcpDom out{is_and, !is_and};
                    for (auto const& ch : r.children) { auto c = self(ch, on_set); out = is_and ? TcpDom{out.ct && c.ct, out.cf || c.cf} : TcpDom{out.ct || c.ct, out.cf && c.cf}; }
                    return out;
                }
                return r.type == "rule-set" ? on_set(r.value) : TcpDom{true, true};
            };
            auto eval_set = [&](std::string_view tag) -> TcpDom {
                auto root_it = file_index.find(tag);
                if (root_it == file_index.end()) return {true, true};
                auto const root = root_it->second;
                if (memo[root].state == Visit::done) return memo[root].dom;
                std::vector<std::pair<std::size_t, bool>> stack{{root, false}};
                auto cached = [&](std::string_view t) noexcept -> TcpDom {
                    auto it = file_index.find(t);
                    return it != file_index.end() && memo[it->second].state == Visit::done ? memo[it->second].dom : TcpDom{true, true};
                };
                while (!stack.empty() && budget) {
                    auto [idx, ready] = stack.back(); stack.pop_back();
                    if (memo[idx].state == Visit::done) continue;
                    auto const& spec = route.files[idx].file;
                    if (!ready) {
                        if (memo[idx].state == Visit::visiting) continue;
                        if (!spec.inline_rules) { memo[idx] = {Visit::done, {true, true}}; continue; }
                        memo[idx].state = Visit::visiting; stack.emplace_back(idx, true);
                        auto collect = [&](this auto const& self, rules::Rule const& r) -> void {
                            if (!budget) return; --budget;
                            if (r.type == "rule-set") {
                                if (auto it = file_index.find(r.value); it != file_index.end() && memo[it->second].state == Visit::unvisited)
                                    stack.emplace_back(it->second, false);
                            } else for (auto const& ch : r.children) self(ch);
                        };
                        for (auto const& sr : spec.inline_rules->rules) collect(sr);
                        continue;
                    }
                    TcpDom out{false, true};
                    for (auto const& sr : spec.inline_rules->rules) { auto c = eval_node(sr, cached); out.ct |= c.ct; out.cf &= c.cf; }
                    memo[idx] = {Visit::done, out};
                }
                return memo[root].state == Visit::done ? memo[root].dom : TcpDom{true, true};
            };
            auto can_match_tcp = [&](PendingOrderedTcpRule const& rule) -> bool {
                if (rule.set) return eval_set(*rule.set).ct;
                if (rule.predicates.rules.empty()) return true;
                TcpDom out{false, true};
                for (auto const& pr : rule.predicates.rules) { auto c = eval_node(pr, eval_set); out.ct |= c.ct; out.cf &= c.cf; }
                return out.ct;
            };
            for (auto const& rule : route.ordered_tcp->rules) {
                if (rule.set) {
                    auto it = file_index.find(*rule.set);
                    if (it == file_index.end()) return error("routing rule-set not found");
                    if (rule.ip_cidr_match_source && route.files[it->second].file.format != RuleFormat::srs && route.files[it->second].file.format != RuleFormat::nxmm)
                        return error("ip-cidr-match-source requires SRS or NXMM format");
                }
                if (rule.fallback_delay_ms && !can_match_tcp(rule))
                    return error("fallback-delay is unsupported on non-TCP routing rules");
            }
        }
        return route;
    }

    inline auto collect_predicate_rule_sets(rules::RuleSet const& rs, std::vector<std::string>& out) -> void {
        auto visit = [&](this auto const& self, rules::Rule const& r) -> void {
            if (r.type == "rule-set" && !r.value.empty()) out.push_back(r.value);
            for (auto const& sub : r.children) self(sub);
        };
        for (auto const& r : rs.rules) visit(r);
    }

    inline auto collect_used_rule_sets(Route const& route, Config const& config, std::vector<std::string>& used) -> bool {
        if (route.ordered_tcp) for (auto const& r : route.ordered_tcp->rules) {
            if (r.set) used.push_back(*r.set);
            collect_predicate_rule_sets(r.predicates, used);
        }
        for (auto const& in : config.inbounds) if (in.tun) {
            for (auto const& tag : in.tun->route_address_sets) used.push_back(tag);
            for (auto const& tag : in.tun->route_exclude_address_sets) used.push_back(tag);
        }
        bool can_have_external_refs = false;
        for (std::size_t i = 0; i < used.size(); ++i) {
            auto f = std::ranges::find(route.files, used[i], [](auto const& x) noexcept -> auto const& { return x.name; });
            if (f == route.files.end()) continue;
            if (f->file.inline_rules) {
                std::vector<std::string> nested;
                collect_predicate_rule_sets(*f->file.inline_rules, nested);
                for (auto& tag : nested) if (!std::ranges::contains(used, tag)) used.push_back(std::move(tag));
            } else if (f->file.format == RuleFormat::kdl || f->file.format == RuleFormat::beve) {
                can_have_external_refs = true;
            }
        }
        return !can_have_external_refs;
    }

    inline auto bind_ordered_resolve_servers(Config& result) -> std::expected<void, std::string> {
        if (!result.ordered_tcp) return {};
        for (auto& rule : result.ordered_tcp->rules) {
            if (!rule.extra.resolve_server_name) continue;
            if (!result.dns) return error("resolve server requires dns configuration");
            auto it = std::ranges::find(result.dns->servers, *rule.extra.resolve_server_name, [](auto const& x) noexcept -> auto const& { return x.name; });
            if (it == result.dns->servers.end())
                return error("resolve DNS server not found: " + *rule.extra.resolve_server_name);
            rule.extra.resolve_server = static_cast<std::size_t>(it - result.dns->servers.begin());
        }
        return {};
    }
}
