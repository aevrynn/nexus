import std;
import config;

namespace {
    auto ss(std::string_view name,std::string_view extra={}) -> std::string {
        return std::format(R"(outbound "{}" type="shadowsocks" {{ server host="127.0.0.1" port=443; method "2022-blake3-aes-128-gcm"; key-file "/key"; {} }}
)",name,extra);
    }
    auto parse(std::string nodes,std::string_view extra_top={}) {
        return config::parse_kdl(std::string(R"(schema-version 1
role "client"
inbounds { inbound "in" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds {
outbound "direct" type="direct"
outbound "block" type="block"
)")+nodes+"}\n"+std::string(extra_top)+R"(routing { final "exit"; }
)");
    }
    auto index_order_and_udp() -> bool {
        config::Config cfg;
        cfg.direct_outbound_name = "direct";
        cfg.block_outbound_name = "block";
        cfg.vless_outbounds.emplace_back().name = "vl";
        cfg.shadowsocks_outbounds.emplace_back().name = "ss";
        cfg.shadowsocks_outbounds.emplace_back().name = "ss-udp";
        cfg.shadowsocks_outbounds.back().config.udp_native = true;
        cfg.trojan_outbounds.emplace_back().name = "trojan";
        cfg.anytls_outbounds.emplace_back().name = "anytls";
        cfg.hysteria2_outbounds.emplace_back().name = "hy";
        cfg.hysteria2_outbounds.back().config.transport.udp = false;
        cfg.snell_outbounds.emplace_back().name = "snell";
        cfg.shadowtls_outbounds.emplace_back().name = "shadow";
        cfg.tuic_outbounds.emplace_back().name = "tuic";
        cfg.masque_outbounds.emplace_back().name = "masque";
        cfg.ssh_outbounds.emplace_back().name = "ssh";
        cfg.naive_outbounds.emplace_back().name = "naive";
        cfg.naive_outbounds.back().config.protocol = config::NaiveProtocol::h3;
        cfg.tcp_proxy_outbounds.emplace_back().name = "socks";
        cfg.tcp_proxy_outbounds.back().config.udp = true;
        cfg.tcp_proxy_outbounds.emplace_back().name = "http";
        cfg.tcp_proxy_outbounds.back().config.protocol = config::TcpProxyProtocol::http_connect;
        cfg.tcp_proxy_outbounds.back().config.udp = true;
        cfg.endpoints.push_back({"server", config::EndpointKind::masque_server, config::MasqueServerEndpoint{}});
        cfg.endpoints.push_back({"wg", config::EndpointKind::wireguard, config::WireGuardEndpoint{}});
        auto check = [&] {
            constexpr std::pair<std::string_view, bool> expected[] = {
                {"direct", true}, {"block", false}, {"vl", true}, {"ss", false}, {"ss-udp", true},
                {"trojan", true}, {"anytls", true}, {"hy", false}, {"snell", true}, {"shadow", false},
                {"tuic", true}, {"masque", true}, {"ssh", false}, {"naive", true}, {"socks", true},
                {"http", false}, {"wg", true}
            };
            std::size_t idx = 0;
            for (auto [name, udp] : expected) {
                if (config::configured_outbound_index(cfg, name) != idx++ ||
                    config::outbound_supports_udp(cfg, name) != udp) return false;
            }
            return !config::configured_outbound_index(cfg, "server") && !config::outbound_supports_udp(cfg, "missing");
        };
        if (!check() || !config::bind_outbound_selectors(cfg, cfg.direct_outbound_name, cfg.block_outbound_name) ||
            !check()) return false;
        // An HTTP CONNECT-UDP proxy can carry a packet detour, whereas a Naive H3 route cannot.
        auto& tuic = cfg.tuic_outbounds.front().config;
        tuic.detour = "http";
        if (!config::bind_outbound_dependencies(cfg, cfg.direct_outbound_name, cfg.block_outbound_name) ||
            tuic.detour_index != 15) return false;
        tuic.detour = "naive";
        auto rejected = config::bind_outbound_dependencies(cfg, cfg.direct_outbound_name, cfg.block_outbound_name);
        return !rejected && rejected.error().contains("TUIC detour");
    }

    auto namespace_collisions() -> bool {
        auto duplicate = [](std::string nodes, std::string_view extra = {}) {
            auto result = parse(std::move(nodes), extra);
            return !result && result.error().contains("names must be unique");
        };
        auto group = std::string("selector \"exit\" { member \"direct\"; }\n");
        auto proxy = std::string("socks5 \"exit\" { server \"127.0.0.1:1089\"; }\n");
        if (!duplicate(ss("exit") + ss("exit")) || !duplicate(ss("exit") + proxy) ||
            !duplicate(ss("exit") + ss("block")) || !duplicate(ss("exit") + ss("direct")) ||
            !duplicate(ss("exit") + group) || !duplicate(group + group)) return false;
        constexpr auto system = R"(endpoints { tailscale "exit" { system #true; interface-name "ts0"; }; }
)";
        if (!duplicate(proxy, system) || !duplicate(group, system) ||
            !duplicate(proxy, "endpoints { tailscale \"exit\" { hostname \"test\"; }; }\n")) return false;
        auto hidden = parse(proxy, R"(endpoints {
            tailscale "sys" { system #true; interface-name "ts0"; }
            tailscale "wg" { hostname "other"; }
        }
)");
        if (!hidden || config::configured_outbound_index(*hidden, "sys") ||
            config::configured_outbound_index(*hidden, "wg") != 3) return false;
        return duplicate(proxy, R"(endpoints {
            tailscale "sys" { system #true; interface-name "ts0"; }
            tailscale "sys" { system #true; interface-name "ts1"; }
        }
)");
    }

    auto provider_leaf_parsing() -> bool {
        auto manifest = config::parse_provider_manifest(R"(
            proxy-providers { file "feed" { path "/tmp/provider.txt"; }; }
            outbounds {
                direct "net"
                socks5 "hop" { server "127.0.0.1:1089"; }
                selector "static" { member "hop"; }
                selector "remote" { use "feed"; }
                outbound "future" type="unknown"
                http-connect "offset" { server "127.0.0.1:1090"; }
                socks5 "last" { server "127.0.0.1:1091"; }
            }
        )");
        if (!manifest || manifest->direct_outbound_name != "net" || manifest->selectors.size() != 1 ||
            config::configured_outbound_index(*manifest, "static") != 2 ||
            manifest->tcp_proxy_outbounds.size() != 3 || manifest->tcp_proxy_outbounds[1].name != "offset" ||
            manifest->tcp_proxy_outbounds.back().config.port != 1091) return false;
        auto malformed = config::parse_provider_manifest(R"(
            proxy-providers { file "feed" { path "/tmp/provider.txt"; }; }
            outbounds {
                direct
                socks5 "first" { server "127.0.0.1:1089"; }
                socks5 "hop" { server host="127.0.0.1" port=0; }
            }
        )");
        return !malformed && !parse("outbound \"exit\" type=\"unknown\"\n");
    }
}
int main() {
    if (!index_order_and_udp()) { std::cerr << "physical index or UDP role mismatch\n"; return 23; }
    if (!namespace_collisions()) { std::cerr << "incorrect outbound name validation\n"; return 24; }
    if (!provider_leaf_parsing()) { std::cerr << "provider leaf parsing mismatch\n"; return 25; }
    auto middle=R"(outbound "middle" type="vless" {
server host="middle.test" port=443
detour "front"
authentication { uuid-file "/uuid"; }
tls { server-name "middle.test"; ca-file "/ca"; verify #true; }
}
)";
    // Forward references cross the parser's protocol-specific index ranges.
    auto result=parse(ss("exit","detour \"middle\";")+middle+ss("front"));
    if (!result || result->default_outbound!=3 || result->vless_outbounds[0].config.detour_index!=4 ||
        result->shadowsocks_outbounds[0].config.detour_index!=2) return 1;
    auto direct=parse(ss("exit","detour \"direct\";"));
    if (!direct || direct->shadowsocks_outbounds[0].config.detour_index!=0) return 2;
    for (auto extra:{"detour \"missing\";", "detour \"block\";", "detour \"exit\";", "detour 2;",
                    "detour \"direct\"; detour \"direct\";", "detour \"direct\" x=1;", "detour \"direct\" { x; };"})
        if (parse(ss("exit",extra))) return 3;
    if (parse(ss("exit","detour \"middle\";")+middle+ss("front","detour \"exit\";"))) return 4;
    if (parse(ss("exit")+ss("orphan"))) return 5;
    std::string chain=ss("exit","detour \"n1\";");
    for (unsigned i=1;i<16;++i)
        chain+=ss(std::format("n{}",i),i==15 ? "" : std::format("detour \"n{}\";",i+1));
    if (!parse(chain) || parse(chain+ss("overflow","detour \"exit\";"))) return 6;
    auto dns=R"(dns { servers { server "boot" type="udp" host="127.0.0.1"; }; }
)";
    auto with_dns=parse(std::string(middle)+ss("front")+
        R"(outbound "exit" type="shadowsocks" { server host="exit.test" port=443; bootstrap-resolver "boot"; detour "middle"; method "2022-blake3-aes-128-gcm"; key-file "/key"; }
)",dns);
    if (!with_dns || with_dns->shadowsocks_outbounds[1].config.bootstrap_index!=0) return 7;

    // display-name hoisting & stripping across leaf outbounds, groups, direct/block + reload_identities invariance.
    auto make_dn = [](std::string_view dn_vless, std::string_view dn_grp, std::string_view dn_dir, bool as_prop) {
        std::string vless_line = as_prop
            ? std::format("    vless \"ob_hk1\" display-name=\"{}\" {{ server \"hk.test:443\"; authentication {{ uuid-file \"/uuid\"; }}; tls {{ server-name \"hk.test\"; ca-file \"/ca\"; verify #true; }}; }}\n", dn_vless)
            : std::format("    vless \"ob_hk1\" {{ display-name \"{}\"; server \"hk.test:443\"; authentication {{ uuid-file \"/uuid\"; }}; tls {{ server-name \"hk.test\"; ca-file \"/ca\"; verify #true; }}; }}\n", dn_vless);
        std::string grp_line = as_prop
            ? std::format("    selector \"grp_proxy\" display-name=\"{}\" {{ member \"ob_hk1\"; member \"direct\"; selected \"ob_hk1\"; }}\n", dn_grp)
            : std::format("    selector \"grp_proxy\" {{ display-name \"{}\"; member \"ob_hk1\"; member \"direct\"; selected \"ob_hk1\"; }}\n", dn_grp);
        std::string dir_line = as_prop
            ? std::format("    direct display-name=\"{}\"\n", dn_dir)
            : std::format("    direct {{ display-name \"{}\"; }}\n", dn_dir);
        return std::string("schema-version 1\nrole \"client\"\ninbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds {\n")
            + dir_line + "    block { display-name \"拦截\"; }\n" + vless_line + grp_line
            + "}\nrouting { global-outbound \"grp_proxy\"; final \"direct\"; }\n";
    };
    auto k_child = make_dn("🇭🇰 香港 IPLC-01", "节点选择", "直连", false);
    auto k_prop = make_dn("🇺🇸 US West 02", "Proxy Group", "Direct", true);
    auto k_plain = std::string(R"kdl(schema-version 1
role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct
    block
    vless "ob_hk1" { server "hk.test:443"; authentication { uuid-file "/uuid"; }; tls { server-name "hk.test"; ca-file "/ca"; verify #true; }; }
    selector "grp_proxy" { member "ob_hk1"; member "direct"; selected "ob_hk1"; }
}
routing { global-outbound "grp_proxy"; final "direct"; }
)kdl");
    auto c_child = config::parse_kdl(k_child);
    auto c_prop = config::parse_kdl(k_prop);
    auto c_plain = config::parse_kdl(k_plain);
    if (!c_child || !c_prop || !c_plain) return 8;
    if (c_child->outbound_display_name("ob_hk1") != "🇭🇰 香港 IPLC-01" ||
        c_child->outbound_display_name("grp_proxy") != "节点选择" ||
        c_child->outbound_display_name("direct") != "直连" ||
        c_child->outbound_display_name("block") != "拦截" ||
        c_child->global_outbound_name != "grp_proxy") return 9;
    if (c_prop->outbound_display_name("ob_hk1") != "🇺🇸 US West 02" ||
        c_prop->outbound_display_name("grp_proxy") != "Proxy Group" ||
        c_prop->outbound_display_name("direct") != "Direct" ||
        !c_plain->outbound_display_name("ob_hk1").empty()) return 10;
    auto id_child = config::reload_identities(k_child);
    auto id_prop = config::reload_identities(k_prop);
    auto id_plain = config::reload_identities(k_plain);
    if (!id_child || !id_prop || !id_plain ||
        id_child->full != id_plain->full || id_prop->full != id_plain->full ||
        id_child->tun_live != id_plain->tun_live || id_prop->tun_live != id_plain->tun_live ||
        id_child->process != id_plain->process || id_child->dns_policy != id_plain->dns_policy) return 11;
    // reselect_outbounds updates outbound_display_names from requested.
    auto reselected = config::reselect_outbounds(*c_child, *c_prop);
    if (!reselected || reselected->outbound_display_name("ob_hk1") != "🇺🇸 US West 02") return 12;
    // Invalid display-name and global-outbound rejections.
    if (config::parse_kdl(k_plain.substr(0, k_plain.find("routing")) +
        "routing { global-outbound \"block\"; final \"direct\"; }\n").has_value()) return 13;
    if (config::parse_kdl(k_plain.substr(0, k_plain.find("routing")) +
        "routing { global-outbound \"missing\"; final \"direct\"; }\n").has_value()) return 14;
    if (config::parse_kdl(R"kdl(schema-version 1; role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct display-name="A" { display-name "B"; }; }
routing { final "direct"; })kdl").has_value()) return 15;
    if (config::parse_kdl(R"kdl(schema-version 1; role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct { display-name 42; }; }
routing { final "direct"; })kdl").has_value()) return 16;
    if (config::parse_kdl("schema-version 1\nrole \"client\"\ninbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds { direct { display-name \"bad\\nname\"; }; }\nrouting { final \"direct\"; }\n").has_value()) return 17;

    // Tailscale endpoint detour (userspace & system mode)
    auto ts_user = config::parse_kdl(R"kdl(
        schema-version 1
        role "client"
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; socks5 "hop" { server "127.0.0.1:1089"; }; }
        endpoints { tailscale "ts-u" { hostname "ts-u"; detour "hop"; }; }
        routing { final "ts-u"; }
    )kdl");
    if (!ts_user || ts_user->endpoints.size() != 1) return 18;
    auto const* ts_u_ep = std::get_if<config::TailscaleEndpoint>(&ts_user->endpoints[0].config);
    if (!ts_u_ep || !ts_u_ep->detour_index || *ts_u_ep->detour_index < 2) return 19;

    auto ts_sys = config::parse_kdl(R"kdl(
        schema-version 1
        role "client"
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; socks5 "hop" { server "127.0.0.1:1089"; }; }
        endpoints { tailscale "ts-s" { system #true; interface-name "ts0"; hostname "ts-s"; detour "hop"; }; }
        routing { final "direct"; }
    )kdl");
    if (!ts_sys || ts_sys->endpoints.size() != 1) return 20;
    auto const* ts_s_ep = std::get_if<config::TailscaleEndpoint>(&ts_sys->endpoints[0].config);
    if (!ts_s_ep || !ts_s_ep->detour_index || *ts_s_ep->detour_index < 2) return 21;

    if (config::parse_kdl(R"kdl(
        schema-version 1
        role "client"
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; block; }
        endpoints { tailscale "ts-bad" { system #true; interface-name "ts0"; detour "block"; }; }
        routing { final "direct"; }
    )kdl").has_value()) return 22;

    std::println("Detour configuration references, display-name hoisting, global-outbound and reload identities passed");
}
