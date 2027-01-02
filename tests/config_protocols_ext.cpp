#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_quic_profile.h"
#include "../include/nexus/protocol_secure_stream.h"
import std;
import config;
import config.kdl_common;
import relay.plugin_keys;
import relay.plugin_options;
import plugin.shadowtls.config;
import plugin.shadowtls.replay;
import plugin.tuic.profile;
import plugin.wireguard.packet;
import plugin.wireguard.multi_peer_outbound;
import plugin.wireguard.config;
import plugin.masque.address;
import plugin.masque.config;
#include "support/protocol_config_profiles.hpp"

auto main() -> int {
    if (!test_plugin_files()) return 1;
    auto rejects_field = [](std::string doc, std::string_view before, std::string_view field) {
        auto pos = doc.find(before);
        return pos != doc.npos && !config::parse_kdl(doc.insert(pos, field));
    };
    auto shadowtls_cfg = R"(
inbounds {
    inbound "stls-in" type="shadowtls" {
        listen host="127.0.0.1" port=8443
        handshake host="127.0.0.1" port=9443
        target host="127.0.0.1" port=10443
        strict-tls13 #true
        authentication { user "u1" password-file="/tmp/p1"; }
    }
}
outbounds {
    outbound "direct" type="direct"
    outbound "stls-out" type="shadowtls" {
        server host="127.0.0.1" port=8443
        strict-tls13 #false
        tcp-fast-open #true
        authentication { password-file "/tmp/p1"; }
        tls { server-name "cover.example"; ca-file "/tmp/ca.pem"; fingerprint "chrome"; verify #true; }
    }
}
routing { final "stls-out"; }
)";
    auto stls_parsed = config::parse_kdl(shadowtls_cfg);
    if (!stls_parsed || !stls_parsed->inbounds.front().plugin || stls_parsed->tcp_proxy_outbounds.size() != 1) return 1;
    auto const& outbound = stls_parsed->tcp_proxy_outbounds.front().config;
    auto const& keys = *relay::plugin::key_services();
    shadowtls::Configuration client(keys, nullptr, true);
    if (!outbound.plugin || outbound.plugin->library != "module:shadowtls" ||
        !shadow_settings(*outbound.plugin, client) || client.strict || outbound.tcp_options.tcp_fast_open != true ||
        !outbound.tls || outbound.tls->fingerprint != config::TlsFingerprint::chrome) return 1;

    auto custom_alpn = std::string(shadowtls_cfg);
    custom_alpn.insert(custom_alpn.find("verify #true"), R"(alpn "h2"; )");
    auto with_alpn = config::parse_kdl(custom_alpn);
    if (!with_alpn || !with_alpn->tcp_proxy_outbounds.front().config.tls ||
        with_alpn->tcp_proxy_outbounds.front().config.tls->alpn != std::vector<std::string>{"h2"}) return 1;
    for (auto field : {R"(alpn ""; )", "record-size-limit 4096; ", "tls-fragment #true; "})
        if (!rejects_field(shadowtls_cfg, "verify #true", field)) return 1;
    for (auto field : {"multiplex { enabled #true; }; ", R"(transport "grpc" { service-name "edge"; }; )",
                       R"(finalmask { tcp { fragment packets="tlshello" length="12-24" interval-ms="0-1"; }; }; )"})
        if (!rejects_field(shadowtls_cfg, "strict-tls13 #false", field)) return 1;

    auto tuic_cfg = R"(
inbounds {
    inbound "tuic-in" type="tuic" {
        listen host="127.0.0.1" port=8444
        congestion-control "bbr"
        authentication { user "u1" uuid-file="/tmp/u1" password-file="/tmp/p1"; }
        tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }
    }
}
outbounds {
    outbound "direct" type="direct"
    outbound "tuic-out" type="tuic" {
        server host="127.0.0.1" port=8444
        congestion-control "bbr"
        udp-over-stream #true
        authentication { uuid-file "/tmp/u1"; password-file "/tmp/p1"; }
        tls { server-name "tuic.example"; ca-file "/tmp/ca.pem"; fingerprint "firefox"; verify #true
            certificate-sha256 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }
    }
}
routing { final "tuic-out"; }
)";
    auto tuic_parsed = config::parse_kdl(tuic_cfg);
    if (!tuic_parsed || !tuic_parsed->inbounds.front().quic_app || tuic_parsed->quic_app_outbounds.size() != 1) return 2;
    auto const& tc = tuic_parsed->quic_app_outbounds.front().config;
    if (!tuic_settings(tuic_parsed->inbounds.front().quic_app->plugin, NX_INBOUND, false, false, NX_QUIC_BBR) ||
        !tuic_settings(tc.plugin, NX_OUTBOUND, false, true, NX_QUIC_BBR) ||
        tc.fingerprint != config::TlsFingerprint::firefox || tc.certificate_sha256.size() != 1) return 2;
    auto old_pin = std::string(tuic_cfg);
    constexpr std::string_view pin_name = "certificate-sha256";
    old_pin.replace(old_pin.find(pin_name), pin_name.size(), "peer-fingerprint");
    if (config::parse_kdl(old_pin)) return 2;

    auto masque_out_cfg = R"(
inbounds {
    inbound "socks" type="socks5" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
}
outbounds {
    outbound "direct" type="direct"
    outbound "mq" type="masque" {
        server host="127.0.0.1" port=8445
        authority "proxy.example"
        authentication { bearer-file "/tmp/bearer"; }
        tls { server-name "proxy.example"; ca-file "/tmp/ca.pem"; fingerprint "safari"; verify #true; }
    }
}
routing { final "mq"; }
)";
    auto mq_parsed = config::parse_kdl(masque_out_cfg);
    if (!mq_parsed || mq_parsed->http3_datagram_outbounds.size() != 1) return 3;
    auto mq = masque_settings(mq_parsed->http3_datagram_outbounds.front().config);
    if (!mq || mq->authority != "proxy.example" || mq->ip ||
        mq_parsed->http3_datagram_outbounds.front().config.fingerprint != config::TlsFingerprint::safari)
        return 3;

    for (auto doc : {tuic_cfg, masque_out_cfg})
        if (!rejects_field(doc, "verify #true", R"(alpn "h3"; )")) return 3;

    for (auto [name, fp] : std::array<std::pair<std::string_view, config::TlsFingerprint>, 7>{
             {{"chrome", config::TlsFingerprint::chrome},
              {"firefox", config::TlsFingerprint::firefox},
              {"safari", config::TlsFingerprint::safari},
              {"ios", config::TlsFingerprint::ios},
              {"android", config::TlsFingerprint::android},
              {"edge", config::TlsFingerprint::edge},
              {"random", config::TlsFingerprint::random}}}) {
        if (!config::parse_tls_fingerprint(name) || *config::parse_tls_fingerprint(name) != fp ||
            config::tls_fingerprint_name(fp) != name)
            return 4;
    }

    for (auto label : {"chrome-159", "firefox-162", "safari-26.3", "ios-26.3", "android-17", "edge-159"})
        if (config::parse_tls_fingerprint(label)) return 4;

    auto tun_cfg = R"(
inbounds {
    inbound "tun-in" type="tun" {
        interface-name "nx-tun0"
        inet4-address "10.77.0.1/24"
        inet6-address "fd77::1/64"
        mtu 1420
        auto-route #true
        strict-route #true
        tcp-flows 512
        tcp-buffer 65536
        udp-idle-ms 30000
        socket-mark 42
        udp-mapping "address-port-dependent"
    }
}
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)";
    auto tun_parsed = config::parse_kdl(tun_cfg);
    if (!tun_parsed || !tun_parsed->inbounds.front().tun ||
        tun_parsed->inbounds.front().tun->interface_name != "nx-tun0" ||
        tun_parsed->inbounds.front().tun->mtu != 1420 ||
        !tun_parsed->inbounds.front().tun->auto_route ||
        !tun_parsed->inbounds.front().tun->strict_route ||
        tun_parsed->inbounds.front().tun->socket_mark != 42u ||
        tun_parsed->direct_tcp_options.binding.routing_mark != 42u ||
        tun_parsed->inbounds.front().tun->udp_mapping != config::UdpNatBehavior::address_port_dependent)
        return 5;
    if (config::parse_kdl("inbounds { inbound \"t\" type=\"tun\" { inet4-address \"10.77.0.1/24\"; endpoint-independent-nat #false; }; }\noutbounds { outbound \"d\" type=\"direct\"; }\nrouting { final \"d\"; }\n"))
        return 5;
    if (config::parse_kdl("inbounds { inbound \"t\" type=\"tun\" {\n    stack \"system\"\n    inet4-address \"10.77.0.1/24\"\n}; }\noutbounds { outbound \"d\" type=\"direct\"; }\nrouting { final \"d\"; }\n"))
        return 5;
    if (config::parse_kdl("inbounds { inbound \"t\" type=\"tun\" {\n    stack \"gvisor\"\n    inet4-address \"10.77.0.1/24\"\n}; }\noutbounds { outbound \"d\" type=\"direct\"; }\nrouting { final \"d\"; }\n"))
        return 5;
    if (config::parse_kdl("inbounds { inbound \"t\" type=\"tun\" {\n    auto-route #true\n}; }\noutbounds { outbound \"d\" type=\"direct\"; }\nrouting { final \"d\"; }\n"))
        return 6;
    if (config::parse_kdl("inbounds { inbound \"t\" type=\"tun\" {\n    mtu 10\n}; }\noutbounds { outbound \"d\" type=\"direct\"; }\nrouting { final \"d\"; }\n"))
        return 7;

    auto wg_cfg = R"(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds { outbound "direct" type="direct"; }
endpoints {
    endpoint "wg" type="wireguard" {
        server host="127.0.0.1" port=51820
        private-key-file "/tmp/wg.key"
        peer-public-key-file "/tmp/wg.pub"
        preshared-key-file "/tmp/wg.psk"
        local-address "10.9.0.2/32"
        local-address "fd09::2/128"
        reserved 1 2 3
        mtu 1380
        keepalive-s 25
        routing-mark 42
    }
}
routing { final "wg"; }
)";
    auto wg_parsed = config::parse_kdl(wg_cfg);
    if (!wg_parsed || wg_parsed->endpoints.size() != 1 || wg_parsed->endpoints.front().kind() != config::EndpointKind::datagram_ip)
        return 8;
    auto const& wg_ep = std::get<config::WireGuardEndpoint>(wg_parsed->endpoints.front().config);
    if (wg_ep.port != 51820 || wg_ep.addresses != std::vector<std::string>{"10.9.0.2/32", "fd09::2/128"} ||
        !wireguard_settings(wg_ep, std::chrono::seconds(25)) ||
        wg_ep.l3.mtu != 1380 || wg_ep.tcp_options.binding.routing_mark != 42u) return 8;

    auto wg_b64 = config::parse_kdl(R"(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds { outbound "d" type="direct"; }
endpoints {
    endpoint "wg" type="wireguard" {
        server host="127.0.0.1" port=51820
        private-key-file "/tmp/wg.key"
        peer-public-key-file "/tmp/wg.pub"
        reserved "AQID"
    }
}
routing { final "wg"; }
)");
    if (!wg_b64 || wg_b64->endpoints.size() != 1) return 9;
    auto const& wg_b64_ep = std::get<config::WireGuardEndpoint>(wg_b64->endpoints.front().config);
    if (!wireguard_settings(wg_b64_ep, std::chrono::seconds(0))) return 9;

    auto mq_ip = config::parse_kdl(R"(
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds {
    outbound "d" type="direct"
    outbound "mq-ip" type="masque" {
        server host="127.0.0.1" port=8445
        authority "proxy.example"
        mode "connect-ip"
        path "/.well-known/masque/ip/*/*/"
        mtu 1360
        local-address "10.10.0.2/32"
        local-address "fd10::2/128"
        authentication { bearer-file "/tmp/bearer"; }
        tls { server-name "proxy.example"; ca-file "/tmp/ca.pem"; verify #true; }
    }
}
routing { final "mq-ip"; }
)");
    if (!mq_ip || mq_ip->http3_datagram_outbounds.size() != 1) return 10;
    auto ip = masque_settings(mq_ip->http3_datagram_outbounds.front().config);
    if (!ip || !ip->ip || ip->mtu != 1360 || ip->local.size() != 2 ||
        ip->local[0].family != 4 || ip->local[1].family != 6) return 10;

    // Wave 31E: ShadowTLS handshake-for-server-name (flat + block) & wildcard-sni.
    auto stls_w31 = config::parse_kdl(R"(
inbounds {
    inbound "stls-in" type="shadowtls" {
        listen host="127.0.0.1" port=8443
        handshake host="127.0.0.1" port=9443
        target host="127.0.0.1" port=10443
        handshake-for-server-name "Alt.Example.COM" "127.0.0.1:9444"
        handshake-for-server-name {
            "cdn.example.com" host="127.0.0.1" port=9445
            server "api.example.com" "127.0.0.1:9446"
        }
        wildcard-sni "authed"
        authentication { user "u1" password-file="/tmp/p1"; }
    }
}
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)");
    if (!stls_w31 || !stls_w31->inbounds.front().plugin) return 11;
    shadowtls::ReplayWindow::Registry history;
    shadowtls::Configuration listener(keys, &history, false);
    if (!shadow_settings(*stls_w31->inbounds.front().plugin, listener) ||
        listener.wildcard != shadowtls::Wildcard::authed || listener.bindings.size() != 3) return 12;
    for (auto [name, port] : {std::pair{"alt.example.com", 9444}, std::pair{"cdn.example.com", 9445},
                              std::pair{"api.example.com", 9446}}) {
        nx_exchange_plan plan{};
        listener.select(name, false, plan);
        if (plan.backend.port != port) return 12;
    }
    // Reject invalid wildcard-sni, duplicate SNI (case-insensitive), and IPv4 SNI.
    for (auto bad_s : {
        R"(wildcard-sni "invalid")",
        R"(wildcard-sni "all"; wildcard-sni "off")",
        R"(handshake-for-server-name "a.example" "127.0.0.1:443"; handshake-for-server-name "A.EXAMPLE" "127.0.0.1:444")",
        R"(handshake-for-server-name "127.0.0.1" "127.0.0.1:443")",
    }) {
        auto doc = std::format(R"(
inbounds {{
    inbound "s" type="shadowtls" {{
        listen host="127.0.0.1" port=8443; handshake host="127.0.0.1" port=9443; target host="127.0.0.1" port=10443;
        authentication {{ user "u1" password-file="/tmp/p1"; }}
        {};
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)", bad_s);
        auto parsed = config::parse_kdl(doc);
        if (!parsed || !parsed->inbounds.front().plugin) return 13;
        shadowtls::Configuration invalid(keys, &history, false);
        auto rc = shadow_settings(*parsed->inbounds.front().plugin, invalid);
        if (rc || rc.error() != std::string_view(bad_s).substr(0, std::string_view(bad_s).find(' '))) return 13;
    }

    // TUIC zero-rtt-handshake (inbound + outbound) and ech-query-server-name.
    auto tuic_w31 = config::parse_kdl(R"(
dns { servers { server "d1" type="udp" host="127.0.0.1"; }; }
inbounds {
    inbound "tuic-in" type="tuic" {
        listen host="127.0.0.1" port=8444
        zero-rtt-handshake #true
        authentication { user "u1" uuid-file="/tmp/u1" password-file="/tmp/p1"; }
        tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }
    }
}
outbounds {
    outbound "direct" type="direct"
    outbound "tuic-out" type="tuic" {
        server host="127.0.0.1" port=8444
        zero-rtt-handshake #true
        authentication { uuid-file "/tmp/u1"; password-file "/tmp/p1"; }
        tls { server-name "tuic.example"; ca-file "/tmp/ca.pem"; ech-dns #true; ech-query-server-name "cloudflare-ech.com"; verify #true; }
    }
}
routing { final "tuic-out"; }
)");
    if (tuic_w31) {
        if (!tuic_settings(tuic_w31->inbounds.front().quic_app->plugin, NX_INBOUND, true) ||
            !tuic_settings(tuic_w31->quic_app_outbounds.front().config.plugin, NX_OUTBOUND, true) ||
            tuic_w31->quic_app_outbounds.front().config.ech.query_server_name != "cloudflare-ech.com")
            return 14;
    } else if (tuic_w31.error() != "ech-dns requires the dns-response feature") {
        return 14;
    }
    // Order-independent ech-query-server-name BEFORE ech-dns #true.
    auto ech_order = config::parse_kdl(R"(
dns { servers { server "d1" type="udp" host="127.0.0.1"; }; }
inbounds { inbound "socks" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
outbounds {
    outbound "d" type="direct"
    outbound "tuic-out" type="tuic" {
        server host="127.0.0.1" port=8444
        zero-rtt-handshake #false
        authentication { uuid-file "/tmp/u1"; password-file "/tmp/p1"; }
        tls { server-name "tuic.example"; ca-file "/tmp/ca.pem"; ech-query-server-name "ech.example.net"; ech-dns #true; verify #true; }
    }
}
routing { final "tuic-out"; }
)");
    if (ech_order) {
        if (ech_order->quic_app_outbounds.front().config.ech.query_server_name != "ech.example.net" ||
            !tuic_settings(ech_order->quic_app_outbounds.front().config.plugin, NX_OUTBOUND, false))
            return 15;
    } else if (ech_order.error() != "ech-dns requires the dns-response feature") {
        return 15;
    }
    // Reject ech-query-server-name without ech-dns, IPv4 query name, or duplicate zero-rtt-handshake.
    for (auto bad_ech : {
        R"(ech-query-server-name "ech.example.net")",
        R"(ech-dns #true; ech-query-server-name "127.0.0.1")",
        R"(ech-dns #true; ech-query-server-name "a.test"; ech-query-server-name "b.test")",
    }) {
        auto doc = std::format(R"(
dns {{ servers {{ server "d1" type="udp" host="127.0.0.1"; }}; }}
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "tuic-out" type="tuic" {{
        server host="127.0.0.1" port=8444
        authentication {{ uuid-file "/tmp/u1"; password-file "/tmp/p1"; }}
        tls {{ server-name "tuic.example"; ca-file "/tmp/ca.pem"; {}; verify #true; }}
    }}
}}
routing {{ final "tuic-out"; }}
)", bad_ech);
        if (config::parse_kdl(doc)) return 16;
    }

    // MASQUE independent SPKI public-key pinning (remote-public-key: raw base64 and PEM).
    {
        constexpr std::string_view kP256Spki =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnpvuZ73kDBsn03QAL1TuxUsrUr0lDcQ6py6Aoy18UZUzQyKwcJcPCWyBOVhLPvjUC9Xhz03DUfrJJp2mP8zAzg==";
        constexpr std::string_view kEd25519Spki =
            "MCowBQYDK2VwAyEALFi77TFFdC6XERZKSXIHYHxXQqM97OePJNuchPLzdjw=";
        constexpr std::string_view kRsa1024Spki =
            "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQGLCKMOx9F7RfbyV9ZR32zK9jDwGLrPtXG2Zj9t0ZdT9BV+8mrDYO3n6ImzNzuLAL6jSoooTuYqeW5rz1SWMCJ7Z6OxP3fKDl3A7dxj+Lvr0IIOOvLT+TlQGUNFhSaQzhquirFRxHbisDfRf3ctxBBmfLE6uNZWJVInjjT6bKYwIDAQAB";
        constexpr std::string_view kRsaPrimeSpki =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwKdAjmBV2dfKE55KqXmddl6VwNO7T1JSWbkGbmZYpwqe8Kp+1cca7kL2ODaY+Wdp/kxT11IeiczUdfH7JLFO4jW4QMvgczKvgK0FCADiGz++NHxv3QE1+KF8C9WrMmgTEeYYJM/EBxt1HBKvrIvnJf6GvuEKCbM2zSiLYsW0sxmXZ1Go2XkKbKhr9Qm62hTE8ByNxhFC2oWuVuAKAEdDUL3PElrKb/TmGk0h34SaqpPWQ5G6tFQnHuG4vaxorZIZQ35SguLmifJIK/eD84r3kLTJgbj7Kcxg+ZJOoM5JibffFfci0SI/9/MolHhixHK4qr9TcICcxqGzPrz/rikPcwIDAQAB";
        constexpr std::string_view kEdIdentitySpki =
            "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        constexpr std::string_view kEdOffCurveSpki =
            "MCowBQYDK2VwAyEAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        constexpr std::string_view kP256CompressedSpki =
            "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADWT2LGM71KK7LlMGTdwy+GqjHCKMUOUhWa64KfdseVlY=";
        constexpr std::string_view kX25519Spki =
            "MCowBQYDK2VuAyEA1Vvwar7Vs21fgBcH0fTJBdFxhoA5bZVVi/Z5Unn4eWE=";

        auto mq_b64 = config::parse_kdl(std::format(R"(
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "mq-pin" type="masque" {{
        server host="127.0.0.1" port=8445
        authority "masque-pin.example"
        authentication {{ bearer-file "/tmp/bearer"; }}
        tls {{ server-name "spoofed.example"; remote-public-key "{}"; verify #true; }}
    }}
}}
routing {{ final "mq-pin"; }}
)", kP256Spki));
        if (!mq_b64 || mq_b64->http3_datagram_outbounds.size() != 1 ||
            !mq_b64->http3_datagram_outbounds.front().config.ca_file.empty() ||
            mq_b64->http3_datagram_outbounds.front().config.remote_public_key_spki.empty())
            return 17;

        auto mq_pem_global_ca = config::parse_kdl(std::format(R"(
certificate {{ ca-file "/tmp/global-ca.pem"; }}
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "mq-pin" type="masque" {{
        server host="127.0.0.1" port=8445
        authority "masque-pin.example"
        authentication {{ bearer-file "/tmp/bearer"; }}
        tls {{
            server-name "spoofed.example"
            remote-public-key "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n"
            verify #true
        }}
    }}
}}
routing {{ final "mq-pin"; }}
)", kEd25519Spki));
        if (!mq_pem_global_ca || mq_pem_global_ca->http3_datagram_outbounds.size() != 1 ||
            !mq_pem_global_ca->http3_datagram_outbounds.front().config.ca_file.empty() ||
            mq_pem_global_ca->http3_datagram_outbounds.front().config.remote_public_key_spki.size() != 44)
            return 18;

        for (auto const& [bad_tls, expected_err] : std::vector<std::pair<std::string, std::string_view>>{
                 {std::format(R"(server-name "s"; ca-file "/tmp/ca.pem"; remote-public-key "{}"; verify #true;)", kP256Spki), "cannot be combined with ca-file"},
                 {std::format(R"(server-name "s"; certificate-sha256 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; remote-public-key "{}"; verify #true;)", kP256Spki), "cannot be combined with certificate-sha256"},
                 {std::format(R"(server-name "s.example"; ech-config-file "/tmp/ech.bin"; remote-public-key "{}"; verify #true;)", kP256Spki), "cannot be combined with ECH"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; remote-public-key "{}"; verify #true;)", kP256Spki, kEd25519Spki), "invalid or duplicate HTTP/3 TLS remote-public-key"},
                 {std::format(R"(server-name "s"; remote-public-key "{}";)", kP256Spki), "HTTP/3 requires authenticated TLS"},
                 {R"(server-name "s"; remote-public-key "not-valid-base64!!!"; verify #true;)", "invalid remote-public-key base64"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kRsa1024Spki), "invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kRsaPrimeSpki), "invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kEdIdentitySpki), "invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kEdOffCurveSpki), "invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kP256CompressedSpki), "non-canonical remote-public-key SPKI DER"},
                 {std::format(R"(server-name "s"; remote-public-key "{}"; verify #true;)", kX25519Spki), "invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER"},
             }) {
            auto doc = std::format(R"(
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "mq-pin" type="masque" {{
        server host="127.0.0.1" port=8445
        authority "masque-pin.example"
        authentication {{ bearer-file "/tmp/bearer"; }}
        tls {{ {} }}
    }}
}}
routing {{ final "mq-pin"; }}
)", bad_tls);
            auto parsed = config::parse_kdl(doc);
            if (parsed || !parsed.error().contains(expected_err)) return 19;
        }

        // TUIC must reject MASQUE-only remote-public-key even when ca-file is present.
        auto bad_tuic = config::parse_kdl(std::format(R"(
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "t" type="tuic" {{
        server host="127.0.0.1" port=8444
        authentication {{ uuid-file "/tmp/u1"; password-file "/tmp/p1"; }}
        tls {{ server-name "tuic.example"; ca-file "/tmp/ca.pem"; remote-public-key "{}"; verify #true; }}
    }}
}}
routing {{ final "t"; }}
)", kP256Spki));
        if (bad_tuic || !bad_tuic.error().contains("unsupported")) return 20;
    }

    std::println("ShadowTLS/TUIC/MASQUE/TUN/WireGuard KDL, ECH query-server-name, zero-rtt-handshake, SPKI pin and SNI config validation passed");
}
