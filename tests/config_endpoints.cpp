// Comprehensive Wave 4B-1 verification: unified endpoints {}, modern fields, and zero-legacy deletions.
import std;
import config;
import rules;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }
}

auto main() -> int {
    auto const base = std::filesystem::temp_directory_path() / "nexus_cfg_ep_test";
    auto np = [&](std::string_view rel) {
        std::string out;
        for (char ch : (base / rel).string()) { if (ch == '\\' || ch == '"') out.push_back('\\'); out.push_back(ch); }
        return out;
    };

    // 1. All 7 endpoint types under top-level endpoints {}, unified namespace, VPN DNS & Tailscale cert provider.
    auto full = config::parse_kdl(std::format(R"kdl(
schema-version 1
role "client"
inbounds {{
    inbound "tun0" type="tun" {{
        inet4-address "172.19.0.1/30"
        udp-mapping "address-port-dependent"
        udp-filtering "address-dependent"
    }}
    inbound "socks" type="socks5" {{
        listen host="127.0.0.1" port=1080
        authentication "none"
    }}
    inbound "snell-in" type="snell" {{
        listen host="127.0.0.1" port=16160
        version 6
        mode "unshaped"
        psk-file "{0}"
        users {{ user "alice" user-file="{1}"; }}
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "snell-v6" type="snell" {{
        server host="198.51.100.1" port=16160
        version 6
        mode "unsafe-raw"
        psk-file "{0}"
        user-file "{2}"
    }}
    outbound "snell-v4-tls" type="snell" {{
        server host="198.51.100.2" port=16161
        version 4
        obfs-mode "tls"
        obfs-host "cdn.example"
        psk-file "{0}"
    }}
    outbound "vpn-group" type="selector" {{
        members "wg0" "ts-a" "ts-b" "ovpn-c" "oc-c" "mq-c" "snell-v6" "snell-v4-tls"
    }}
}}
endpoints {{
    endpoint "wg0" type="wireguard" {{
        system #true
        interface-name "nx-wg0"
        mtu 1400
        udp-mapping "address-dependent"
        udp-filtering "address-port-dependent"
        udp-nat-max 4096
        udp-timeout-ms 45000
        on-demand #true
        idle-timeout-s 90
        private-key-file "{3}"
        local-address "10.8.0.2/32" "fd08::2/128"
        peer {{
            server host="198.51.100.10" port=51820
            public-key-file "{4}"
            allowed-ips "10.8.0.0/24"
            reserved 7 8 9
        }}
    }}
    tailscale "ts-a" {{
        hostname "workstation"
        auth-key-file "{5}"
        ephemeral #true
        accept-routes #true
        advertise-routes "10.20.0.0/16"
        exit-node "exit-tokyo"
        exit-node-allow-lan-access #false
        discover-paths #true
        stun-server host="198.51.100.53" port=3478
    }}
    endpoint "ts-b" type="tailscale" {{
        control-url "https://hs.example.com"
        state-dir "{6}"
        listen-port 41642
        mtu 1360
        idle-timeout-s 86400
    }}
    openvpn-client "ovpn-c" {{
        servers {{
            server host="vpn1.example" port=1194 transport="udp"
            server host="vpn2.example" port=443 transport="tcp"
        }}
        remote-random #true
        transport "udp"
        data-ciphers "aes-128-gcm" "chacha20-poly1305"
        tls {{
            server-name "vpn.example"
            ca-file "{7}"
            client-cert-file "{8}"
            client-key-file "{9}"
            peer-fingerprint "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }}
        static-key-file "{10}"
        tls-auth-mode "tls-crypt-v2"
        key-direction 1
        authentication username="bob" password-file="{11}"
        reneg-sec 1800
        reneg-bytes 104857600
        reneg-pkts 50000
        mss-fix 1360
        pull-filter "accept" "route 10."
        pull-filter "ignore" "redirect-gateway"
        pull-filter "reject" "dhcp-option DNS 8.8.8.8"
        route-no-pull #true
        explicit-exit-notify 2
        detour "direct"
    }}
    openvpn-server "ovpn-s" {{
        listen host="127.0.0.1" port=11940
        transport "udp"
        max-clients 64
        address "10.90.0.0/24" "fd90::/64"
        users {{ user "alice" password-file="{12}"; }}
        tls {{
            certificate-file "{13}"
            private-key-file "{14}"
            verify-client-certificate "optional"
            client-ca-file "{15}"
        }}
        data-ciphers "aes-256-gcm" "aes-128-gcm"
        push {{
            routes "10.90.0.0/24"
            dns "10.90.0.1"
            search-domains "corp.internal"
            redirect-gateway #true
            ping 15
            ping-restart 60
        }}
        reneg-sec 3600
        mss-fix 1380
    }}
    openconnect "oc-c" {{
        server host="gw.corp.example" port=443
        tls {{
            server-name "gw.corp.example"
            ca-file "{7}"
            client-cert-file "{16}"
            client-key-file "{17}"
        }}
        authentication {{
            username "carol"
            password-file "{18}"
            group "eng"
            token-mode "totp"
            token-secret-file "{19}"
        }}
        dtls #true
        dtls-fallback #true
        dpd 25
        keepalive 15
        user-agent "AnyConnect Test 1.0"
    }}
    masque-client "mq-c" {{
        server host="masque.example" port=443
        authority "masque.example"
        version 2
        disable-version-fallback #true
        path "/.well-known/masque/ip/*/*/"
        headers {{ "x-tenant" "acme"; }}
        authentication {{ bearer-file "{20}"; }}
        tls {{ server-name "masque.example"; ca-file "{7}"; }}
        local-address "10.70.0.2/32"
        advertise-routes "10.70.0.0/24"
        mtu 1340
    }}
    masque-server "mq-s" {{
        listen host="127.0.0.1" port=8443
        authority "masque.example"
        version 3 2
        path "/.well-known/masque/ip/*/*/"
        authentication {{ bearer-file "{20}"; }}
        tls {{ certificate-provider "ts-cert"; }}
        address "10.71.0.1/24"
        client-address "10.71.0.2/32"
        advertise-routes "10.71.0.0/24"
        allow-ip "10.71.0.0/24"
    }}
}}
certificate-providers {{
    tailscale "ts-cert" endpoint="ts-a"
}}
dns {{
    servers {{
        local "sys"
        tailscale "ts-dns" endpoint="ts-a" accept-default-resolvers=#true accept-search-domain=#true
        openvpn "ovpn-dns" endpoint="ovpn-c" accept-search-domain=#false
        openconnect "oc-dns" endpoint="oc-c"
    }}
    rules {{
        - dns-server-address="100.100.100.100/32" action="route" server="ts-dns"
        - dns-search-domain="corp.internal" action="route" server="ovpn-dns"
    }}
    final "sys"
}}
routing {{
    rules udp=#true {{
        - route-options fallback-delay="300ms"
        - dns-server-address "100.100.100.100/32" to="ts-a"
        - dns-search-domain "corp.internal" action="bypass"
    }}
    final "vpn-group"
}}
)kdl",
        np("snell.psk"), np("alice.user"), np("snell.user"), np("wg.key"), np("p1.pub"),
        np("ts-a.key"), np("state/ts-b"), np("ca.pem"), np("cli.crt"), np("cli.key"),
        np("tc2.key"), np("pw"), np("alice.pw"), np("ovpn-s.crt"), np("ovpn-s.key"),
        np("client-ca.pem"), np("oc.crt"), np("oc.key"), np("oc.pw"), np("totp.secret"),
        np("bearer")));
    require(full.has_value(), full ? "ok" : "full 7-endpoint config failed: " + full.error());
    require(full->endpoints.size() == 8, "8 endpoints parsed (2 tailscale + 6 others)");
    require(full->certificate_providers.size() == 1 && full->certificate_providers[0].endpoint_tag == "ts-a", "tailscale cert provider");
    require(full->dns && full->dns->servers.size() == 4 &&
            full->dns->servers[1].kind == config::DnsServerKind::tailscale && full->dns->servers[1].accept_default_resolvers &&
            full->dns->servers[2].kind == config::DnsServerKind::openvpn && !full->dns->servers[2].accept_search_domain &&
            full->dns->servers[3].kind == config::DnsServerKind::openconnect, "VPN DNS servers parsed");

    auto const& wg = std::get<config::WireGuardEndpoint>(full->endpoints[0].config);
    require(wg.l3.tag == "wg0" && wg.l3.system && wg.l3.interface_name == "nx-wg0" && wg.l3.mtu == 1400 &&
            wg.l3.udp_mapping == config::UdpNatBehavior::address_dependent &&
            wg.l3.udp_filtering == config::UdpNatBehavior::address_port_dependent &&
            wg.l3.udp_nat_max == 4096 && wg.l3.udp_timeout_ms == 45000 && wg.l3.on_demand && wg.l3.idle_timeout_s == 90,
            "WireGuard L3 options + tag");
    auto const& ts_a = std::get<config::TailscaleEndpoint>(full->endpoints[1].config);
    require(ts_a.l3.tag == "ts-a" && ts_a.control_url == "https://controlplane.tailscale.com" && !ts_a.control_key && !ts_a.ca_file, "Tailscale zero-pin defaults + tag");
    auto const& ts_b = std::get<config::TailscaleEndpoint>(full->endpoints[2].config);
    require(ts_b.l3.tag == "ts-b" && !ts_b.l3.system && ts_b.l3.idle_timeout_s == 86400u, "Tailscale idle-timeout-s uint32 (B-L1) + tag");
    auto const& ov_c = std::get<config::OpenVpnClientEndpoint>(full->endpoints[3].config);
    require(ov_c.l3.tag == "ovpn-c" && ov_c.servers.size() == 2 && ov_c.remote_random && ov_c.data_ciphers.size() == 2 &&
            ov_c.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2 && ov_c.pull_filters.size() == 3 &&
            ov_c.route_no_pull && ov_c.explicit_exit_notify == 2 && ov_c.reneg_sec == 1800 && ov_c.mss_fix == 1360,
            "OpenVPN client modern fields + tag");
    auto const& ov_s = std::get<config::OpenVpnServerEndpoint>(full->endpoints[4].config);
    require(ov_s.l3.tag == "ovpn-s" && ov_s.max_clients == 64 && ov_s.addresses.size() == 2 && ov_s.users.size() == 1 &&
            ov_s.verify_client_certificate == config::ClientCertVerify::optional &&
            ov_s.push.redirect_gateway && ov_s.push.dns.size() == 1 && ov_s.push.search_domains.size() == 1,
            "OpenVPN server modern fields + tag");
    auto const& oc_c = std::get<config::OpenConnectEndpoint>(full->endpoints[5].config);
    require(oc_c.l3.tag == "oc-c" && oc_c.token_mode == config::OpenConnectTokenMode::totp && oc_c.token_secret_file && oc_c.user_agent == "AnyConnect Test 1.0",
            "OpenConnect modern fields + tag");
    auto const& mq_c = std::get<config::MasqueClientEndpoint>(full->endpoints[6].config);
    require(mq_c.l3.tag == "mq-c" && mq_c.version == 2 && mq_c.disable_version_fallback && mq_c.headers.size() == 1 && mq_c.advertise_routes.size() == 1,
            "MASQUE client modern fields + tag");
    auto const& mq_s = std::get<config::MasqueServerEndpoint>(full->endpoints[7].config);
    require(mq_s.l3.tag == "mq-s" && mq_s.versions.size() == 2 && mq_s.certificate_provider == "ts-cert" && mq_s.allow_ips.size() == 1,
            "MASQUE server modern fields + tag");
    require(full->ordered_tcp && full->ordered_tcp->rules[0].fallback_delay_ms == 300 &&
            full->ordered_tcp->rules[2].action == config::OrderedTcpAction::bypass,
            "route fallback-delay duration + bypass action");

    // 2-6. Endpoint-only, tag collision, non-routable server, mismatched DNS/cert-provider, FakeIP TUN check.
    auto ep_only = config::parse_kdl("schema-version 1; role \"client\"\noutbounds { direct \"direct\"; }\nendpoints { tailscale \"ts0\" { ephemeral #true; }; }\nrouting { final \"ts0\"; }\n");
    require(ep_only.has_value(), ep_only ? "ok" : "endpoint-only config failed: " + ep_only.error());
    require(!config::parse_kdl("schema-version 1; role \"client\"\noutbounds { direct \"direct\"; outbound \"dup\" type=\"socks5\" { server host=\"127.0.0.1\" port=1081; }; }\nendpoints { tailscale \"dup\" { ephemeral #true; }; }\nrouting { final \"direct\"; }\n").has_value(), "outbound/endpoint tag collision rejected");
    require(!config::parse_kdl(std::format("schema-version 1; role \"client\"\noutbounds {{ direct \"direct\"; }}\nendpoints {{ openvpn-server \"ovpn-s\" {{ listen host=\"127.0.0.1\" port=11940; address \"10.90.0.0/24\"; tls {{ certificate-file \"{}\"; private-key-file \"{}\"; }}; }}; }}\nrouting {{ final \"ovpn-s\"; }}\n", np("c.pem"), np("k.pem"))).has_value(), "routing to non-routable openvpn-server rejected");
    require(!config::parse_kdl(std::format("schema-version 1; role \"client\"\noutbounds {{ direct \"direct\"; }}\nendpoints {{ wireguard \"wg0\" {{ server host=\"198.51.100.1\" port=51820; private-key-file \"{}\"; peer-public-key-file \"{}\"; }}; }}\ndns {{ servers {{ tailscale \"bad\" endpoint=\"wg0\"; }}; final \"bad\"; }}\nrouting {{ final \"direct\"; }}\n", np("k"), np("p"))).has_value(), "mismatched DNS endpoint kind rejected");
    require(!config::parse_kdl(std::format("schema-version 1; role \"client\"\noutbounds {{ direct \"direct\"; }}\nendpoints {{ wireguard \"wg0\" {{ server host=\"198.51.100.1\" port=51820; private-key-file \"{}\"; peer-public-key-file \"{}\"; }}; }}\ncertificate-providers {{ tailscale \"ts-cert\" endpoint=\"wg0\"; }}\nrouting {{ final \"direct\"; }}\n", np("k"), np("p"))).has_value(), "mismatched tailscale cert-provider endpoint rejected");
    require(!config::parse_kdl("schema-version 1; role \"client\"\ninbounds { tun \"t\" { inet4-address \"172.19.0.1/30\"; udp-mapping \"endpoint-independent\"; }; }\noutbounds { direct \"direct\"; }\ndns { servers { udp \"u\" host=\"127.0.0.1\" port=5353; }; final \"u\"; fake-ip server=\"u\" ipv4-pool=\"198.18.0.0/16\"; }\nrouting { final \"direct\"; }\n").has_value(), "fake-ip with endpoint-independent udp-mapping rejected");

    // 7. ALL breaking deletions rejected (zero compat shims!).
    std::array<std::pair<std::string_view, std::string>, 9> const deleted_cases{{
        {"outbound wireguard", std::format("schema-version 1; role \"client\"; inbounds {{ socks5 \"s\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }}; }}; outbounds {{ direct \"direct\"; outbound \"w\" type=\"wireguard\" {{ server host=\"1.1.1.1\" port=51820; private-key-file \"{}\"; peer-public-key-file \"{}\"; }}; }}; routing {{ final \"direct\"; }}", np("k"), np("p"))},
        {"outbound tailscale", std::format("schema-version 1; role \"client\"; inbounds {{ socks5 \"s\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }}; }}; outbounds {{ direct \"direct\"; outbound \"t\" type=\"tailscale\" {{ endpoint-file \"{}\"; }}; }}; routing {{ final \"direct\"; }}", np("ts.kdl"))},
        {"outbound openvpn", std::format("schema-version 1; role \"client\"; inbounds {{ socks5 \"s\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }}; }}; outbounds {{ direct \"direct\"; outbound \"o\" type=\"openvpn\" {{ server host=\"1.1.1.1\" port=1194; tls {{ server-name \"a.test\"; ca-file \"{}\"; }}; }}; }}; routing {{ final \"direct\"; }}", np("ca"))},
        {"outbound openconnect", std::format("schema-version 1; role \"client\"; inbounds {{ socks5 \"s\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }}; }}; outbounds {{ direct \"direct\"; outbound \"o\" type=\"openconnect\" {{ server host=\"1.1.1.1\" port=443; authentication cookie-file=\"{}\"; tls {{ server-name \"a.test\"; ca-file \"{}\"; }}; }}; }}; routing {{ final \"direct\"; }}", np("ck"), np("ca"))},
        {"tun connect-ip-outbound", "schema-version 1; role \"client\"; inbounds { tun \"t\" { inet4-address \"172.19.0.1/30\"; connect-ip-outbound \"m\"; }; }; outbounds { direct \"direct\"; }; routing { final \"direct\"; }"},
        {"tun endpoint-independent-nat", "schema-version 1; role \"client\"; inbounds { tun \"t\" { inet4-address \"172.19.0.1/30\"; endpoint-independent-nat #false; }; }; outbounds { direct \"direct\"; }; routing { final \"direct\"; }"},
        {"tun gso", "schema-version 1; role \"client\"; inbounds { tun \"t\" { inet4-address \"172.19.0.1/30\"; gso #true; }; }; outbounds { direct \"direct\"; }; routing { final \"direct\"; }"},
        {"dns independent-cache", "schema-version 1; role \"client\"; inbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; } }; outbounds { direct \"direct\"; }; dns { independent-cache #true; servers { local \"l\"; }; final \"l\"; }; routing { final \"direct\"; }"},
        {"numeric fallback-delay", "schema-version 1; role \"client\"; inbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }; outbounds { direct \"direct\"; }; routing { rules { - route-options fallback-delay=300; }; final \"direct\"; }"},
    }};
    for (auto const& [label, kdl] : deleted_cases) {
        require(!config::parse_kdl(kdl).has_value(), std::string("deleted legacy syntax must fail: ") + std::string(label));
    }

    // 8. Pass B1 audit regressions: B-M4, B-M11, B-M12, B-L1, C-H6.
    // B-M4: openvpn-server certificate-provider without file cert/key rejected at parse time.
    require(!config::parse_kdl(R"kdl(
schema-version 1; role "client"
outbounds { direct "direct"; }
endpoints {
    tailscale "ts0" { ephemeral #true; }
    openvpn-server "ovpn-s" {
        listen host="127.0.0.1" port=11940
        address "10.90.0.0/24"
        tls { certificate-provider "ts-cert"; }
    }
}
certificate-providers { tailscale "ts-cert" endpoint="ts0"; }
routing { final "direct"; }
)kdl").has_value(), "B-M4: openvpn-server certificate-provider rejected at parse time");

    // B-M12 (upgraded): system #true supported on tailscale and openvpn-server, and duplicate system interface-name rejected.
    require(config::parse_kdl(R"kdl(
schema-version 1; role "client"
outbounds { direct "direct"; }
endpoints { tailscale "ts0" { system #true; interface-name "ts-sys0"; ephemeral #true; }; }
routing { final "direct"; }
)kdl").has_value(), "tailscale system #true accepted");
    require(config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
outbounds {{ direct "direct"; }}
endpoints {{
    openvpn-server "ovpn-s" {{
        system #true
        interface-name "ovpns-sys0"
        listen host="127.0.0.1" port=11940
        address "10.90.0.1/24"
        tls {{ certificate-file "{}"; private-key-file "{}"; }}
    }}
}}
routing {{ final "direct"; }}
)kdl", np("c.pem"), np("k.pem"))).has_value(), "openvpn-server system #true accepted");
    require(!config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
inbounds {{ inbound "tun0" type="tun" {{ interface-name "nx-dup"; inet4-address "172.19.0.1/30"; }}; }}
outbounds {{ direct "direct"; }}
endpoints {{
    wireguard "wg0" {{ system #true; interface-name "nx-dup"; private-key-file "{}"; peer-public-key-file "{}"; server host="198.51.100.1" port=51820; }}
}}
routing {{ final "direct"; }}
)kdl", np("k"), np("p"))).has_value(), "duplicate system TUN interface-name rejected");
    require(!config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
outbounds {{ direct "direct"; }}
endpoints {{ wireguard "wg0" {{ system #true; interface-name "nx+bad"; private-key-file "{}"; local-address "10.8.0.2/32"; peer {{ server host="198.51.100.1" port=51820; public-key-file "{}"; }}; }}; }}
routing {{ final "direct"; }}
)kdl", np("wg.key"), np("p.pub"))).has_value(), "invalid endpoint interface-name '+' rejected");
    require(config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
outbounds {{ direct "direct"; }}
endpoints {{ wireguard "wg0" {{ system #true; interface-name "nx-wg_0.1"; private-key-file "{}"; local-address "10.8.0.2/32"; peer {{ server host="198.51.100.1" port=51820; public-key-file "{}"; }}; }}; }}
routing {{ final "direct"; }}
)kdl", np("wg.key"), np("p.pub"))).has_value(), "valid endpoint interface-name accepted");

    // B-M11: child-node & property forms of accept-default-resolvers / accept-search-domain on OpenVPN/OpenConnect.
    auto vpn_dns_flags = config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
outbounds {{ direct "direct"; }}
endpoints {{
    openvpn-client "ov" {{
        server host="vpn.example" port=1194
        tls {{ server-name "vpn.example"; ca-file "{0}"; }}
    }}
    openconnect "oc" {{
        server host="gw.example" port=443
        tls {{ server-name "gw.example"; ca-file "{0}"; }}
        authentication {{ cookie-file "{1}"; }}
    }}
}}
dns {{
    servers {{
        openvpn "ov-dns" endpoint="ov" {{
            accept-default-resolvers #true
            accept-search-domain #false
        }}
        openconnect "oc-dns" endpoint="oc" accept-default-resolvers=#true accept-search-domain=#false
    }}
    final "ov-dns"
}}
routing {{ final "direct"; }}
)kdl", np("ca.pem"), np("cookie")));
    require(vpn_dns_flags.has_value() && vpn_dns_flags->dns && vpn_dns_flags->dns->servers.size() == 2 &&
            vpn_dns_flags->dns->servers[0].accept_default_resolvers && !vpn_dns_flags->dns->servers[0].accept_search_domain &&
            vpn_dns_flags->dns->servers[1].accept_default_resolvers && !vpn_dns_flags->dns->servers[1].accept_search_domain,
            "B-M11: openvpn/openconnect accept-default-resolvers & accept-search-domain flags");

    // B-L1: idle-timeout-s == 65536 does not wrap to 0.
    auto l1_cfg = config::parse_kdl(std::format(R"kdl(
schema-version 1; role "client"
outbounds {{ direct "direct"; }}
endpoints {{
    wireguard "wg1" {{
        idle-timeout-s 65536
        private-key-file "{0}"
        peer {{ server host="198.51.100.10" port=51820; public-key-file "{1}"; }}
    }}
}}
routing {{ final "wg1"; }}
)kdl", np("wg.key"), np("p.pub")));
    require(l1_cfg.has_value() && std::get<config::WireGuardEndpoint>(l1_cfg->endpoints[0].config).l3.idle_timeout_s == 65536u,
            "B-L1: idle-timeout-s 65536 preserved without uint16 wraparound");

    // R2B1-M4: Native-OS absolute path validation rejects foreign-OS and malformed paths.
#if defined(_WIN32)
    auto native_paths = config::parse_kdl(R"kdl(
schema-version 1; role "client"
outbounds { direct "direct"; }
endpoints {
    openvpn-client "ovw" {
        server host="vpn.example" port=1194
        tls { server-name "vpn.example"; ca-file "C:\\nexus\\certs\\ca.pem"; client-cert-file "D:/nexus/certs/cli.crt"; client-key-file "\\\\fileserver\\certs\\cli.key"; }
        static-key-file "\\\\?\\C:\\nexus\\ta.key"
    }
}
dns { servers { tls "dot" host="1.1.1.1" port=853 server-name="one.one.one.one" ca-file="\\\\?\\UNC\\fileserver\\certs\\ca.pem"; hosts "win-hosts" file="C:/Windows/System32/drivers/etc/hosts"; }; final "dot"; }
routing { final "direct"; }
)kdl");
    require(native_paths.has_value(), native_paths ? "ok" : "Windows absolute paths failed: " + native_paths.error());
    constexpr std::array<std::string_view, 10> bad_paths = {
        "/etc/ca.pem", "relative/ca.pem", "C:relative.pem", "\\\\root-relative.pem",
        "\\\\\\\\serveronly", "\\\\\\\\server\\\\", "\\\\\\\\.\\\\share", "\\\\\\\\?\\\\bad", "\\\\\\\\?\\\\C:/bad", "\\\\\\\\?\\\\UNC\\\\server\\\\"
    };
#else
    auto native_paths = config::parse_kdl(R"kdl(
schema-version 1; role "client"
outbounds { direct "direct"; }
endpoints { openvpn-client "ovp" { server host="vpn.example" port=1194; tls { server-name "vpn.example"; ca-file "/etc/nexus/ca.pem"; }; }; }
routing { final "direct"; }
)kdl");
    require(native_paths.has_value(), native_paths ? "ok" : "POSIX absolute path failed: " + native_paths.error());
    constexpr std::array<std::string_view, 8> bad_paths = {
        "relative/ca.pem", "C:\\\\nexus\\\\certs\\\\ca.pem", "D:/nexus/certs/cli.crt",
        "\\\\\\\\fileserver\\\\certs\\\\cli.key", "\\\\\\\\?\\\\C:\\\\nexus\\\\ta.key", "C:relative.pem", "\\\\root-relative.pem", "\\\\\\\\serveronly"
    };
#endif
    for (std::string_view bad_path : bad_paths) {
        auto kdl = std::format("schema-version 1; role \"client\"\noutbounds {{ direct \"direct\"; }}\n"
            "endpoints {{ openvpn-client \"ov\" {{ server host=\"vpn.example\" port=1194; tls {{ server-name \"vpn.example\"; ca-file \"{}\"; }}; }}; }}\n"
            "routing {{ final \"direct\"; }}\n", bad_path);
        require(!config::parse_kdl(kdl).has_value(), std::string("R2B1-M4 reject non-native/invalid path: ") + std::string(bad_path));
    }

    // R2B1-L10: Reject fallback-delay on UDP-only rules; accept on TCP-capable rules.
    constexpr std::string_view kInb = "inbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n";
    for (std::string_view bad_rule : {
        "- route-options fallback-delay=\"50ms\" { protocol \"wireguard\"; }",
        "- route-options fallback-delay=\"50ms\" { protocol \"tailscale-disco\"; }",
        "- route-options fallback-delay=\"50ms\" { network \"udp\"; }", "- route-options fallback-delay=\"50ms\" { protocol \"quic\"; }",
        "- route-options fallback-delay=\"50ms\" { not { network \"tcp\"; }; }", "- route-options fallback-delay=\"50ms\" { and { network \"udp\"; port 443; }; }",
        "- route-options fallback-delay=\"50ms\" rule-set=\"udp-rs\"", "- route-options fallback-delay=\"50ms\" { and { rule-set \"udp-rs\"; port 443; }; }"
    }) {
        auto kdl = std::format("schema-version 1; role \"client\"\n{}outbounds {{ direct \"direct\"; }}\n"
            "routing {{\n rulesets {{ udp-rs type=\"inline\" {{ network \"udp\"; }}; }}\n rules {{ {} }}\n final \"direct\"\n}}\n", kInb, bad_rule);
        auto r = config::parse_kdl(kdl);
        require(!r.has_value() && r.error().find("fallback-delay") != std::string::npos,
                std::string("R2B1-L10 reject UDP-only fallback-delay: ") + std::string(bad_rule) + (r ? " (unexpectedly parsed)" : " -> " + r.error()));
    }
    for (std::string_view ok_rule : {
        "- route-options fallback-delay=\"50ms\"", "- route-options fallback-delay=\"50ms\" { network \"tcp\"; }",
        "- route-options fallback-delay=\"50ms\" { or { network \"tcp\"; network \"udp\"; }; }"
    }) {
        auto parsed = config::parse_kdl(std::format("schema-version 1; role \"client\"\n{}outbounds {{ direct \"direct\"; }}\n"
            "routing {{ rules {{ {} }}; final \"direct\"; }}\n", kInb, ok_rule));
        require(parsed.has_value(), parsed ? "ok" : "R2B1-L10 accept TCP-capable fallback-delay: " + parsed.error());
    }
    // R3B1-M2: 30-level diamond DAG (2^30 paths) validates in O(V+E) time without stalling.
    auto make_diamond = [&](std::string_view leaf, std::string_view rule) {
        std::string sets;
        for (int i = 0; i < 30; ++i) sets += std::format(" d{} type=\"inline\" {{ rule-set \"d{}\"; rule-set \"d{}\"; }};\n", i, i + 1, i + 1);
        sets += std::format(" d30 type=\"inline\" {{ {}; }};\n", leaf);
        return std::format("schema-version 1; role \"client\"\n{}outbounds {{ direct \"direct\"; }}\nrouting {{\n rulesets {{\n{} }}\n rules {{ {} }}\n final \"direct\"\n}}\n", kInb, sets, rule);
    };
    auto t0 = std::chrono::steady_clock::now();
    auto d_udp = config::parse_kdl(make_diamond("network \"udp\"", "- route-options fallback-delay=\"50ms\" rule-set=\"d0\""));
    auto d_and = config::parse_kdl(make_diamond("protocol \"quic\"", "- route-options fallback-delay=\"50ms\" { and { rule-set \"d0\"; port 443; }; }"));
    auto d_tcp = config::parse_kdl(make_diamond("network \"tcp\"", "- route-options fallback-delay=\"50ms\" rule-set=\"d0\""));
    auto d_cyc = config::parse_kdl(std::format("schema-version 1; role \"client\"\n{}outbounds {{ direct \"direct\"; }}\n"
        "routing {{ rulesets {{ c0 type=\"inline\" {{ rule-set \"c1\"; }}; c1 type=\"inline\" {{ rule-set \"c0\"; }}; }}; "
        "rules {{ - route-options fallback-delay=\"50ms\" rule-set=\"c0\"; }}; final \"direct\"; }}\n", kInb));
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    require(elapsed_ms < 2000, std::format("R3B1-M2 diamond ruleset validation stalled: {}ms", elapsed_ms));
    require(!d_udp && d_udp.error().contains("fallback-delay") && !d_and && d_and.error().contains("fallback-delay"), "R3B1-M2 diamond UDP-only rejected");
    require(d_tcp.has_value() && d_cyc.has_value(), "R3B1-M2 diamond TCP & cyclic rulesets parsed cleanly");
    // B2-M6/M7 & SPKI validation for MASQUE endpoints.
    auto make_mq_kdl = [&](std::string_view name, std::string_view extra) {
        return std::format("schema-version 1; role \"server\"\nendpoints {{ masque-server \"{}\" {{ listen \"127.0.0.1:8443\"; authority \"masque.example\"; {} authentication {{ bearer-file \"{}\"; }}; tls {{ certificate-file \"{}\"; private-key-file \"{}\"; }}; address \"10.71.0.1/24\"; client-address \"10.71.0.2/24\"; advertise-routes \"10.71.0.0/24\"; allow-ip \"10.71.0.0/24\"; }}; }}\noutbounds {{ direct \"direct\"; }}\nrouting {{ final \"direct\"; }}\n", name, extra, np("mq.bearer"), np("ca.pem"), np("cli.key"));
    };
    require(!config::parse_kdl(make_mq_kdl("mq-bad", "system #true;")).has_value(), "B2-M7 reject system masque-server client-address with host bits");
    require(config::parse_kdl(make_mq_kdl("mq-pool", "")).has_value(), "B2-M6 accept userspace masque-server host-bit lease pool");
    auto bad_spki = config::parse_kdl(std::format("schema-version 1; role \"client\"\n{}endpoints {{ masque-client \"mq-rpk\" {{ server host=\"masque.example\" port=443; tls {{ server-name \"masque.example\"; remote-public-key \"bm90LWEtZGVyLXNwa2k=\"; }}; }}; }}\noutbounds {{ direct \"direct\"; }}\nrouting {{ final \"direct\"; }}\n", kInb));
    require(!bad_spki && bad_spki.error().contains("remote-public-key"), "MASQUE client endpoint rejects non-DER remote-public-key");
    std::println("config_endpoints: ALL PASSED");
    return 0;
}
