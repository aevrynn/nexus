import std;
import config;

namespace {
    auto ss(std::string_view name,std::string_view extra={}) -> std::string {
        return std::format(R"(outbound "{}" type="shadowsocks" {{ server host="127.0.0.1" port=443; method "2022-blake3-aes-128-gcm"; key-file "/key"; {} }}
)",name,extra);
    }
    auto parse(std::string nodes,std::string_view extra_top={}) {
        return config::parse_kdl(std::string(R"(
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
        if (!manifest || manifest->providers.size() != 1 || manifest->providers.front().name != "feed") return false;
        auto const& cfg = manifest->config;
        if (cfg.direct_outbound_name != "net" || cfg.selectors.size() != 1 ||
            config::configured_outbound_index(cfg, "static") != 2 ||
            cfg.tcp_proxy_outbounds.size() != 3 || cfg.tcp_proxy_outbounds[1].name != "offset" ||
            cfg.tcp_proxy_outbounds.back().config.port != 1091) return false;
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

    auto provider_client_binding() -> bool {
        auto raw = [](std::string_view client) {
            return std::format(R"(
                dns {{ servers {{ local "sys"; }}; default "sys"; final "sys"; }}
                http-clients {{
                    default "{}"
                    bootstrap {{ outbound "static"; ca-file "/tmp/ca.pem"; }}
                    deferred {{ outbound "remote"; ca-file "/tmp/ca.pem"; }}
                    balanced {{ outbound "auto"; ca-file "/tmp/ca.pem"; }}
                }}
                proxy-providers {{ http "feed" {{ url "https://example.com/feed"; }} }}
                outbounds {{
                    direct
                    selector "static" {{ member "direct"; }}
                    selector "remote" {{ use "feed"; }}
                    load-balance "auto" {{ member "direct"; }}
                }}
            )", client);
        };
        auto manifest = config::parse_provider_manifest(raw("bootstrap"));
        if (!manifest || manifest->providers.size() != 1 || manifest->providers.front().http_client != "bootstrap")
            return false;
        auto const& clients = manifest->config.http_clients;
        if (clients.size() != 3 || clients[0].resolver != "sys" || clients[0].outbound_index != 0 ||
            clients[1].outbound_index != 1 || clients[2].outbound_index != 1) return false;
        for (auto client : {"deferred", "balanced", "unknown"}) {
            if (config::parse_provider_manifest(raw(client))) return false;
        }
        return true;
    }

    auto provider_boundary() -> bool {
        constexpr std::string_view providers = R"(
            proxy-providers {
                file "first" { path "/tmp/first.txt"; }
                file "last" { path "/tmp/last.txt"; }
            }
        )";
        auto absent = config::parse_provider_manifest("// proxy-providers { use }\noutbounds { direct; }\n");
        if (!absent || absent->has_provider_block || !absent->providers.empty()) return false;
        for (std::string_view node : {providers, std::string_view{"proxy-providers {}\n"},
                std::string_view{R"("\u{70}roxy-providers" {}
)"}}) {
            auto result = parse(ss("exit"), node);
            if (result || !result.error().contains("provider sync")) return false;
            auto manifest = config::parse_provider_manifest(node);
            if (!manifest || !manifest->has_provider_block || manifest->providers.size() != (node==providers ? 2u : 0u))
                return false;
            auto reload = config::reload_identities(node);
            if (reload || !reload.error().contains("provider sync")) return false;
        }
        for (auto group : {"selector", "fallback", "url-test", "load-balance"}) {
            auto raw = std::format(R"(outbounds {{ {} "exit" {{ use "first" "last"; }} }}
{})", group, providers);
            auto manifest = config::parse_provider_manifest(raw);
            if (!manifest || manifest->providers.size() != 2 || !manifest->config.selectors.empty()) return false;
            auto result = parse(std::format("{} \"exit\" {{ member \"direct\"; use \"first\"; }}\n", group));
            if (result || !result.error().contains("provider sync")) return false;
        }
        auto escaped = parse(R"(outbound "exit" type="selector" { member "direct"; "\u{75}se" "first"; }
)");
        if (escaped || !escaped.error().contains("provider sync")) return false;
        auto reload = config::reload_identities("outbounds { selector \"exit\" { use \"first\"; } }\n");
        if (reload || !reload.error().contains("provider sync")) return false;
        for (auto uses : {"use \"first\" \"first\"", "use \"first\"; use \"first\"", "use \"unknown\"",
                          "use", "use 1", "use \"first\" invalid=#true"}) {
            auto raw = std::format("{}\noutbounds {{ selector \"exit\" {{ {}; }} }}\n", providers, uses);
            if (config::parse_provider_manifest(raw)) return false;
        }
        if (config::parse_provider_manifest(R"(outbounds { selector "exit" { use "first"; } })") ||
            config::parse_provider_manifest(R"(outbounds { selector { use "first"; } })") ||
            config::parse_provider_manifest(R"(proxy-providers { file "a" { path "/tmp/a"; include "["; } })") ||
            config::parse_provider_manifest(R"(proxy-providers { http "a" { url "https://example.com"; } })"))
            return false;
        auto expanded = parse(R"(selector "exit" display-name="use proxy-providers" {
            member "direct"
            members "block"
            selected "direct"
        }
)");
        return expanded && expanded->selectors.size()==1 && expanded->selectors[0].members.size()==2;
    }
    auto parameterized() -> bool {
        std::string input = R"kdl(
outbounds {
    direct
    selector "pick" {
        member "wg" peer="east"
        member "ts" exit-node="paris"
        member "ts" exit-node="100.64.1.2"
        selected "ts" exit-node="paris"
    }
    reference "city" endpoint="ts" exit-node="paris"
}
endpoints {
    tailscale "ts" {
        hostname "workstation"
        auth-key-file "/auth.key"
        mtu 1320
        exit-node "stockholm"
        exit-node-allow-lan-access #false
    }
    wireguard "wg" {
        private-key-file "/wg.key"
        local-address "10.40.0.2/32"
        peer "west" {
            server host="198.51.100.1" port=51820
            peer-public-key-file "/west.key"
            allowed-ips "10.0.0.0/8"
        }
        peer "east" {
            server host="198.51.100.2" port=51820
            peer-public-key-file "/east.key"
            allowed-ips "192.0.2.0/24"
            mtu 1300
            keepalive-s 17
        }
    }
}
routing {
    rules { - "domain" "example.net" to="wg" peer="east"; }
    final "ts" exit-node="paris"
}
)kdl";
        if constexpr (std::filesystem::path::preferred_separator == '\\') {
            for (auto name : {"/auth.key", "/wg.key", "/west.key", "/east.key"}) input.insert(input.find(name), "C:");
        }
        auto cfg = config::parse_kdl(input);
        if (!cfg) { std::cerr << cfg.error() << '\n'; return false; }
        if (cfg->endpoints.size() != 5 || cfg->default_outbound_name != "city" ||
            cfg->selectors.size() != 1 || cfg->selectors.front().selected != "city") return false;
        auto const& ts = std::get<config::TailscaleEndpoint>(cfg->endpoints[0].config);
        if (ts.exit_nodes != std::vector<std::string>{"100.64.1.2", "paris"} || ts.exit_node != "stockholm") return false;
        auto const& city = std::get<config::TailscaleEndpoint>(cfg->endpoints[3].config);
        if (city.exit_parent != "ts" || city.exit_node != "paris" || city.l3.mtu != 1320 ||
            !city.auth_key_file.empty() || city.exit_node_allow_lan_access) return false;
        auto const& wg = std::get<config::WireGuardEndpoint>(cfg->endpoints[4].config);
        if (cfg->endpoints[4].name != "wg[peer=east]" || wg.peers.size() != 1 ||
            wg.peers.front().allowed_ips != std::vector<std::string>{"192.0.2.0/24"} ||
            wg.peers.front().mtu != 1300 || wg.host != "198.51.100.2" || wg.keepalive_s != 17) return false;
        auto change = [&](std::string_view match, std::string_view replacement) {
            return std::string(input).replace(input.find(match), match.size(), replacement);
        };
        auto identity = config::reload_identities(input);
        auto switched = config::reload_identities(change(R"(selected "ts" exit-node="paris")", R"(selected "wg" peer="east")"));
        if (!identity || !switched || identity->full != switched->full) return false;
        auto layered = config::parse_kdl(change("private-key-file", R"(detour "ts" exit-node="paris"; private-key-file)"));
        if (!layered || !layered->endpoints.back().detour_index() ||
            layered->endpoints.back().detour_index() != config::configured_outbound_index(*layered, "city")) return false;
        return !config::parse_kdl(change(R"(peer "west")", R"(peer "east")")) &&
               !config::parse_kdl(change(R"(peer="east")", R"(peer="missing")")) &&
               !config::parse_kdl(change(R"(peer="east")", R"(exit-node="east")")) &&
               !config::parse_kdl(change("private-key-file", "udp-bind-port 51820; private-key-file")) &&
               !config::parse_kdl(change("private-key-file", "system #true; private-key-file")) &&
               !config::parse_kdl(change("hostname", R"(detour "ts" exit-node="paris"; hostname)")) &&
               !config::parse_kdl(change("reference", R"(reference "dup" endpoint="ts" exit-node="paris"; reference)"));
    }
    auto plugin_configuration() -> bool {
        std::string input = R"kdl(
inbounds {
    plugin "accept" {
        listen host="127.0.0.1" port=1080
        library "acceptor"
        protocol "accept-v1"
        options "in-v1"
    }
}
outbounds {
    direct
    outbound "exit" type="plugin" {
        server host="192.0.2.1" port=443
        library "dialer"
        options "out-v1"
        udp #true
    }
}
routing { final "exit"; }
libraries {
    library "acceptor" path="/opt/nexus/in.so"
    library "dialer" path="/opt/nexus/out.so"
}
)kdl";
        std::string root = "/opt/nexus/";
        if constexpr (std::filesystem::path::preferred_separator == '\\') {
            input.insert(input.find("/opt/nexus/in.so"), "C:");
            input.insert(input.find("/opt/nexus/out.so"), "C:");
            root.insert(0, "C:");
        }
        auto cfg = config::parse_kdl(input);
        if constexpr (!config::plugins_supported)
            return !cfg && cfg.error().contains("Linux with glibc") &&
                !parse(R"(plugin "exit" { server "192.0.2.1:443"; library "/opt/nexus/out.so"; }
)");
        if (!cfg) { std::cerr << cfg.error() << '\n'; return false; }
        if (cfg->inbounds.size() != 1 || cfg->tcp_proxy_outbounds.size() != 1) return false;
        auto const& in = cfg->inbounds.front();
        auto const& out = cfg->tcp_proxy_outbounds.front().config;
        if (in.type != config::Inbound::plugin || in.port != 1080 || !in.plugin ||
            in.plugin->library != root + "in.so" || in.plugin->options != "in-v1" ||
            in.plugin->protocol != "accept-v1" || in.plugin->structured_options ||
            out.protocol != config::TcpProxyProtocol::plugin || !out.plugin || out.port != 443 ||
            out.plugin->library != root + "out.so" || out.plugin->options != "out-v1" ||
            !config::outbound_supports_udp(*cfg, "exit")) return false;
        auto change = [&](std::string_view match, std::string_view replacement) {
            return std::string(input).replace(input.find(match), match.size(), replacement);
        };
        auto tls = std::format(R"(tls {{ server-name "vpn.test"; ca-file "{}ca"; verify #true; alpn "custom"; }})", root);
        auto tcp = config::parse_kdl(change("udp #true", tls));
        if (!tcp || config::outbound_supports_udp(*tcp, "exit") || !tcp->tcp_proxy_outbounds.front().config.tls ||
            tcp->tcp_proxy_outbounds.front().config.tls->alpn != std::vector<std::string>{"custom"}) return false;
        if (!config::parse_kdl(change(R"(outbound "exit" type="plugin")", R"(plugin "exit")"))) return false;
        auto before = config::reload_identities(input);
        auto changed_in = config::reload_identities(change("in-v1", "in-v2"));
        auto changed_out = config::reload_identities(change("/opt/nexus/out.so", "/opt/nexus/other.so"));
        if (!before || !changed_in || !changed_out || before->full == changed_in->full ||
            before->full == changed_out->full) return false;
        auto structured = change(R"(options "out-v1")", R"(protocol "example"; options { server "plugin-value"; nested { mode 42; }; })");
        auto parsed = config::parse_kdl(structured);
        if (!parsed) { std::cerr << parsed.error() << '\n'; return false; }
        auto const& spec = parsed->tcp_proxy_outbounds.front().config.plugin;
        if (!spec || spec->protocol != "example" || !spec->structured_options ||
            !spec->options.contains("plugin-value") || !spec->options.contains("42") || spec->options.contains("options")) return false;
        auto nested = config::reload_identities(structured);
        auto updated = config::reload_identities(structured.replace(structured.find("mode 42"), 7, "mode 43"));
        auto renamed = config::reload_identities(change("accept-v1", "accept-v2"));
        if (!nested || !updated || nested->full == updated->full || !renamed || renamed->full == before->full) return false;
        return !config::parse_kdl(change("udp #true", tls.replace(tls.find("#true"), 5, "#false"))) &&
               !config::parse_kdl(change("accept-v1", "")) &&
               !config::parse_kdl(change("accept-v1", "bad name")) &&
               !config::parse_kdl(change("listen host", R"(protocol "duplicate"; listen host)")) &&
               !config::parse_kdl(change("udp #true", "options { mode 42; }")) &&
               !config::parse_kdl(change(R"(options "out-v1")", R"(options "mixed" { mode 42; })")) &&
               !config::parse_kdl(change(root + "in.so", "in.so")) &&
               !config::parse_kdl(change(root + "out.so", "out.so")) &&
               !config::parse_kdl(change(R"(library "dialer")", "")) &&
               !config::parse_kdl(change("in-v1", R"(in\u{0}v1)")) &&
               !config::parse_kdl(change("out-v1", R"(out\u{0}v1)")) &&
               !config::parse_kdl(change("udp #true", R"(options "")")) &&
               !config::parse_kdl(change("listen host", R"(authentication "none"; listen host)"));
    }
}
int main() {
    if (!plugin_configuration()) { std::cerr << "plugin configuration mismatch\n"; return 29; }
    if (!parameterized()) { std::cerr << "endpoint reference mismatch\n"; return 28; }
    if (!index_order_and_udp()) { std::cerr << "physical index or UDP role mismatch\n"; return 23; }
    if (!namespace_collisions()) { std::cerr << "incorrect outbound name validation\n"; return 24; }
    if (!provider_leaf_parsing()) { std::cerr << "provider leaf parsing mismatch\n"; return 25; }
    if (!provider_boundary()) { std::cerr << "provider expansion boundary mismatch\n"; return 26; }
    if (!provider_client_binding()) { std::cerr << "provider HTTP client binding mismatch\n"; return 27; }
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
        R"(outbound "exit" type="shadowsocks" { server host="exit.test" port=443; domain-resolver "boot"; detour "middle"; method "2022-blake3-aes-128-gcm"; key-file "/key"; }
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
        return std::string("inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds {\n")
            + dir_line + "    block { display-name \"拦截\"; }\n" + vless_line + grp_line
            + "}\nrouting { global-outbound \"grp_proxy\"; final \"direct\"; }\n";
    };
    auto k_child = make_dn("🇭🇰 香港 IPLC-01", "节点选择", "直连", false);
    auto k_prop = make_dn("🇺🇸 US West 02", "Proxy Group", "Direct", true);
    auto k_plain = std::string(R"kdl(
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
        id_prop->dns_policy != id_plain->dns_policy || id_child->dns_policy != id_plain->dns_policy) return 11;
    // reselect_outbounds updates outbound_display_names from requested.
    auto reselected = config::reselect_outbounds(*c_child, *c_prop);
    if (!reselected || reselected->outbound_display_name("ob_hk1") != "🇺🇸 US West 02") return 12;
    // Invalid display-name and global-outbound rejections.
    if (config::parse_kdl(k_plain.substr(0, k_plain.find("routing")) +
        "routing { global-outbound \"block\"; final \"direct\"; }\n").has_value()) return 13;
    if (config::parse_kdl(k_plain.substr(0, k_plain.find("routing")) +
        "routing { global-outbound \"missing\"; final \"direct\"; }\n").has_value()) return 14;
    if (config::parse_kdl(R"kdl(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct display-name="A" { display-name "B"; }; }
routing { final "direct"; })kdl").has_value()) return 15;
    if (config::parse_kdl(R"kdl(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct { display-name 42; }; }
routing { final "direct"; })kdl").has_value()) return 16;
    if (config::parse_kdl("inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds { direct { display-name \"bad\\nname\"; }; }\nrouting { final \"direct\"; }\n").has_value()) return 17;

    // Tailscale endpoint detour (userspace & system mode)
    auto ts_user = config::parse_kdl(R"kdl(
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; socks5 "hop" { server "127.0.0.1:1089"; }; }
        endpoints { tailscale "ts-u" { hostname "ts-u"; detour "hop"; }; }
        routing { final "ts-u"; }
    )kdl");
    if (!ts_user || ts_user->endpoints.size() != 1) return 18;
    auto const* ts_u_ep = std::get_if<config::TailscaleEndpoint>(&ts_user->endpoints[0].config);
    if (!ts_u_ep || !ts_u_ep->detour_index || *ts_u_ep->detour_index < 2) return 19;

    auto ts_sys = config::parse_kdl(R"kdl(
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; socks5 "hop" { server "127.0.0.1:1089"; }; }
        endpoints { tailscale "ts-s" { system #true; interface-name "ts0"; hostname "ts-s"; detour "hop"; }; }
        routing { final "direct"; }
    )kdl");
    if (!ts_sys || ts_sys->endpoints.size() != 1) return 20;
    auto const* ts_s_ep = std::get_if<config::TailscaleEndpoint>(&ts_sys->endpoints[0].config);
    if (!ts_s_ep || !ts_s_ep->detour_index || *ts_s_ep->detour_index < 2) return 21;

    if (config::parse_kdl(R"kdl(
        inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
        outbounds { direct; block; }
        endpoints { tailscale "ts-bad" { system #true; interface-name "ts0"; detour "block"; }; }
        routing { final "direct"; }
    )kdl").has_value()) return 22;

    std::println("Detour configuration references, display-name hoisting, global-outbound and reload identities passed");
}
