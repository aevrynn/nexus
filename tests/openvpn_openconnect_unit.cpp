#include "../include/nexus/protocol_ip.h"
import std;
import config;
import crypto;
import relay.plugin_keys;
import relay.plugin_options;
import plugin.openvpn.profile;
import plugin.openvpn.tunnel;
import plugin.openvpn.mssfix;
import openvpn.ovpn_parser;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.otp;
import plugin.openconnect.xml;
import plugin.openconnect.http;
import plugin.openconnect.cstp;
import plugin.openconnect.hello;
import plugin.openconnect.records;
import plugin.openconnect.dtls;
import plugin.openconnect.worker;
import relay.endpoints.vpn_dns_registry;
import rulefile;

#include "openvpn_v2_crypto_tests.hpp"
#include "openvpn_v2_proto_tests.hpp"
#include "openconnect_dtls_tests.hpp"
#include "openconnect_worker_tests.hpp"
#include "openvpn_otp_dns_tests.hpp"
#include "openvpn_proto_edge_tests.hpp"

namespace {
    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto make_static_key_pem() -> std::string {
        std::string pem = "-----BEGIN OpenVPN Static key V1-----\n";
        for (int line = 0; line < 16; ++line) {
            for (int b = 0; b < 16; ++b) {
                auto v = static_cast<unsigned>((line * 17 + b * 13 + 7) & 0xff);
                pem += std::format("{:02x}", v);
            }
            pem += '\n';
        }
        pem += "-----END OpenVPN Static key V1-----\n";
        return pem;
    }

    auto test_openvpn_tls_auth_and_tls_crypt() -> void {
        using namespace ovpn;
        using ovpn_v2_tests::api;
        auto pem = make_static_key_pem();
        auto key = parse_static_key_v1(pem);
        require(key.has_value(), "parse_static_key_v1");

        ControlPacket orig{
            .opcode = Opcode::control_hard_reset_client_v2,
            .key_id = 0,
            .session_id = 0x1122334455667788ull,
            .packet_id = 0,
        };
        auto plain = encode_control_packet(orig);
        require(plain.has_value(), "encode_control_packet");

        // 1. tls-auth (HMAC-SHA256, key-direction 1 on client / 0 on server).
        TlsAuthCodec cli_ta(api), srv_ta(api);
        require(cli_ta.init(*key, KeyDirection::client_1, false), "cli tls-auth init");
        require(srv_ta.init(*key, KeyDirection::client_0, false), "srv tls-auth init");
        auto ta_wire = cli_ta.wrap(*plain, 1700000001u);
        require(ta_wire.has_value(), "tls-auth wrap");
        auto ta_unwrapped = srv_ta.unwrap(*ta_wire);
        require(ta_unwrapped && *ta_unwrapped == *plain, "tls-auth unwrap matches plain");
        // Replay rejected.
        require(!srv_ta.unwrap(*ta_wire).has_value(), "tls-auth replay rejected");
        // P2-3: Advancing timestamp with higher packet_id preserves replay window bitmap!
        {
            ControlReplayWindow rw;
            require(rw.check_and_record(1, 100) && rw.check_and_record(2, 100), "seed replay window");
            require(rw.check_and_record(3, 101), "timestamp bump with higher pid accepted");
            require(!rw.check_and_record(2, 101), "P2-3 duplicate pid after timestamp bump still rejected");
            require(rw.check_and_record(1, 200), "new key epoch with higher timestamp & reset pid accepted");
        }
        // Tampered packet rejected.
        auto tampered = *ta_wire;
        tampered.back() ^= 0x01;
        require(!srv_ta.unwrap(tampered).has_value(), "tls-auth tamper rejected");

        // 2. tls-auth (HMAC-SHA1, bidirectional).
        TlsAuthCodec sha1_a(api), sha1_b(api);
        require(sha1_a.init(*key, KeyDirection::bidirectional, true), "sha1 tls-auth init a");
        require(sha1_b.init(*key, KeyDirection::bidirectional, true), "sha1 tls-auth init b");
        auto sha1_wire = sha1_a.wrap(*plain, 1700000002u);
        require(sha1_wire && sha1_wire->size() == plain->size() + 20 + 8, "sha1 tag length 20");
        auto sha1_plain = sha1_b.unwrap(*sha1_wire);
        require(sha1_plain && *sha1_plain == *plain, "sha1 tls-auth unwrap");

        // 3. tls-crypt (AES-256-CTR + HMAC-SHA256) bidirectional client <-> server.
        ControlPacket ctrl_msg{
            .opcode = Opcode::control_v1,
            .key_id = 0,
            .session_id = 0xaabbccddeeff0011ull,
            .acks = {0},
            .remote_session_id = 0x1122334455667788ull,
            .packet_id = 1,
            .payload = {'S', 'E', 'C', 'R', 'E', 'T', '_', 'T', 'L', 'S', '_', 'B', 'Y', 'T', 'E', 'S'},
        };
        auto ctrl_plain = encode_control_packet(ctrl_msg);
        require(ctrl_plain.has_value(), "encode control_v1");

        TlsCryptCodec cli_tc(api), srv_tc(api);
        require(cli_tc.init(*key, false), "cli tls-crypt init");
        require(srv_tc.init(*key, true), "srv tls-crypt init");
        auto tc_wire = cli_tc.wrap(*ctrl_plain, 1700000010u);
        require(tc_wire.has_value(), "tls-crypt wrap");
        // Plaintext payload must not appear in cleartext inside wire bytes!
        std::string_view wire_sv(reinterpret_cast<char const*>(tc_wire->data()), tc_wire->size());
        require(!wire_sv.contains("SECRET_TLS_BYTES"), "tls-crypt encrypts control body");
        auto tc_plain = srv_tc.unwrap(*tc_wire);
        require(tc_plain && *tc_plain == *ctrl_plain, "tls-crypt unwrap exact match");
        require(!srv_tc.unwrap(*tc_wire).has_value(), "tls-crypt replay rejected");

        // Server -> Client direction.
        auto s2c_wire = srv_tc.wrap(*ctrl_plain, 1700000011u);
        require(s2c_wire.has_value(), "tls-crypt s2c wrap");
        auto s2c_plain = cli_tc.unwrap(*s2c_wire);
        require(s2c_plain && *s2c_plain == *ctrl_plain, "tls-crypt s2c unwrap");
        auto tc_bad = *s2c_wire;
        tc_bad[20] ^= 0x80;
        require(!cli_tc.unwrap(tc_bad).has_value(), "tls-crypt tampered tag rejected");
    }

    auto test_openvpn_push_mtls_and_server() -> void {
        using namespace ovpn;
        using ovpn_v2_tests::api;
        using ovpn_v2_tests::parse_push_reply;
        // 1. Extended PUSH_REPLY encode/parse round-trip.
        PushConfig push{};
        push.topology_subnet = true;
        push.local_v4 = std::array<std::uint8_t, 4>{10, 8, 0, 2};
        push.netmask_v4 = std::array<std::uint8_t, 4>{255, 255, 255, 0};
        push.gateway_v4 = std::array<std::uint8_t, 4>{10, 8, 0, 1};
        push.local_v6 = std::array<std::uint8_t, 16>{0xfd, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        push.prefix_v6 = 64;
        push.gateway_v6 = std::array<std::uint8_t, 16>{0xfd, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        push.redirect_gateway = true;
        push.redirect_gateway_v6 = true;
        push.routes_v4.push_back({{192, 168, 10, 0}, {255, 255, 255, 0}, std::array<std::uint8_t, 4>{10, 8, 0, 1}});
        push.routes_v6.push_back({{0xfd, 0x20}, 48, std::nullopt});
        push.dns_servers = {"1.1.1.1", "8.8.8.8"};
        push.search_domains = {"corp.example"};
        push.mtu = 1420;
        push.peer_id = 42;
        push.cipher = Cipher::aes_256_gcm;
        push.ping_s = 15;
        push.ping_restart_s = 90;

        auto encoded_push = encode_push_reply(api, push);
        auto parsed_push = parse_push_reply(encoded_push);
        require(parsed_push.has_value(), "parse_push_reply round-trip");
        require(parsed_push->local_v4 == push.local_v4 && parsed_push->netmask_v4 == push.netmask_v4, "push IPv4");
        require(parsed_push->local_v6 == push.local_v6 && parsed_push->prefix_v6 == 64 && parsed_push->gateway_v6 == push.gateway_v6, "push IPv6");
        require(parsed_push->routes_v4.size() == 1 && parsed_push->routes_v4[0] == push.routes_v4[0], "push routes_v4");
        require(parsed_push->routes_v6.size() == 1 && parsed_push->routes_v6[0] == push.routes_v6[0], "push routes_v6");
        require(parsed_push->dns_servers == push.dns_servers && parsed_push->search_domains == push.search_domains, "push DNS/domain");
        require(parsed_push->redirect_gateway && parsed_push->redirect_gateway_v6 && parsed_push->topology_subnet, "push flags");
        require(parsed_push->mtu == 1420 && parsed_push->peer_id == 42 && parsed_push->ping_s == 15 && parsed_push->ping_restart_s == 90, "push scalars");
        // R8 P2-3: omitted ping/ping-restart must stay std::nullopt (do not clobber local keepalive 0); explicit ping 0 preserved.
        {
            auto no_ping = parse_push_reply("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0");
            require(no_ping && !no_ping->ping_s.has_value() && !no_ping->ping_restart_s.has_value(), "R8 P2-3 omitted ping stays nullopt");
            std::uint16_t local_ping = 0;
            std::uint32_t local_restart = 60;
            apply_push_keepalive(local_ping, local_restart, *no_ping);
            require(local_ping == 0 && local_restart == 60, "R8 P2-3 local keepalive 0 preserved when server omits ping");
            auto pushed_15 = parse_push_reply("PUSH_REPLY,ping 15,ping-restart 45");
            require(pushed_15 && pushed_15->ping_s == 15 && pushed_15->ping_restart_s == 45, "R8 P2-3 explicit ping 15 parsed");
            apply_push_keepalive(local_ping, local_restart, *pushed_15);
            require(local_ping == 15 && local_restart == 45, "R8 P2-3 explicit server ping 15 applied");
            for (std::uint32_t seconds : {0u, 65535u, 65536u, 86400u}) {
                PushConfig config;
                config.ping_restart_s = seconds;
                auto decoded = parse_push_reply(encode_push_reply(api, config));
                require(decoded && decoded->ping_restart_s == seconds, "ping-restart PUSH_REPLY round trip");
                apply_push_keepalive(local_ping, local_restart, *decoded);
                require(local_ping == 15 && local_restart == seconds, "ping-restart preserves the local interval");
            }
            require(!parse_push_reply("PUSH_REPLY,ping-restart 86401"), "reject PUSH_REPLY timeout over 24h");
            PushConfig dirty; dirty.dns_servers = {"1.1.1.1", "8.8.8.8,redirect-gateway"}; dirty.search_domains = {"ok.local", "bad\nline"};
            auto enc_dirty = encode_push_reply(api, dirty);
            require(enc_dirty.contains("1.1.1.1") && !enc_dirty.contains("redirect-gateway") && !enc_dirty.contains("bad\nline") &&
                    !enc_dirty.contains("ping"), "P2-7 strip injected + R8 P2-3 omit unset ping");
        }
        // A-H3: ControlChannel reorder buffer must enforce strict 64 KiB byte cap.
        {
            ControlChannel cc(0x1111, true);
            ControlPacket rst{.opcode = Opcode::control_hard_reset_client_v2, .key_id = 0,
                              .session_id = 0x2222, .packet_id = 0};
            require(cc.on_packet(rst).has_value(), "A-H3 server reset accepted");
            std::vector<std::uint8_t> big_payload(20000, 0x41);
            // Send out-of-order pids 2, 3, 4 (missing pid 1) -> 60 KiB buffered ok; pid 5 pushes > 64 KiB -> rejected!
            for (std::uint32_t pid = 2; pid <= 4; ++pid) {
                ControlPacket cp{.opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x2222,
                                 .remote_session_id = 0x1111, .packet_id = pid, .payload = big_payload};
                auto r = cc.on_packet(cp);
                require(r.has_value(), "A-H3 reorder <= 64KiB accepted");
            }
            ControlPacket over{.opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x2222,
                               .remote_session_id = 0x1111, .packet_id = 5, .payload = big_payload};
            require(!cc.on_packet(over).has_value(), "A-H3 reorder > 64KiB rejected");
        }
        require(!parse_push_reply("PUSH_REPLYbogus").has_value(), "P2-7 PUSH_REPLY delimiter");
    }

    auto prepare_openconnect(config::NamedEndpoint const& endpoint, std::string_view expected_error = {})
        -> std::unique_ptr<openconnect::Profile> {
        auto const& client = std::get<config::OpenConnectEndpoint>(endpoint.config);
        require(client.application.library == "builtin:openconnect" && client.application.options.empty() &&
                client.application.structured_options && !client.application.structured_options.nodes().empty(),
                "native OpenConnect projects structured plugin options");
        relay::plugin::Options options;
        require(options.assign(client.application).has_value(), "project OpenConnect options");
        auto view = *options.get();
        view.read_file = [](void*, std::size_t index, nx_option_text* out) noexcept -> int {
            if (index || !out) return -1;
            *out = {"cookie-value\n", 13};
            return 0;
        };
        auto flags = NX_IP_HAS_TLS | (client.client_cert_file ? NX_IP_HAS_CLIENT_CERT : 0u) |
            (client.detour_index.value_or(0) >= 2 ? NX_IP_DETOUR : 0u);
        auto* raw = openconnect::prepare(relay::plugin::key_services(), &view, flags);
        require(options.error() == expected_error, "OpenConnect field diagnostic");
        return std::unique_ptr<openconnect::Profile>(static_cast<openconnect::Profile*>(raw));
    }

    auto prepare_ovpn(config::NamedEndpoint const& endpoint) -> std::unique_ptr<ovpn::Profile> {
        auto const& client = std::get<config::OpenVpnClientEndpoint>(endpoint.config);
        require(client.application.library == "builtin:openvpn" && client.application.options.empty() &&
                client.application.structured_options && !client.application.structured_options.nodes().empty(),
                "native OpenVPN projects structured plugin options");
        relay::plugin::Options options;
        require(options.assign(client.application).has_value(), "project OpenVPN options");
        auto view = *options.get();
        // The SDK assigns the static key a file index. Substitute only its
        // contents so this test never accesses a machine-wide credential.
        view.read_file = [](void*, std::size_t index, nx_option_text* out) noexcept -> int {
            if (index || !out) return -1;
            static auto const key = make_static_key_pem();
            *out = {key.data(), key.size()};
            return 0;
        };
        return ovpn::configure(ovpn_v2_tests::api, view, NX_IP_HAS_MEMORY_TLS);
    }

    auto test_kdl_openvpn_and_openconnect_config() -> void {
        for (auto seconds : {0u, 65535u, 65536u, 86400u, 86401u}) {
            auto parsed = config::parse_kdl(std::format(R"kdl(
outbounds {{ direct; }}
endpoints {{
    openvpn-client "ov" {{
        server host="vpn.example" port=1194
        tls {{ server-name "vpn.example"; ca-file "/etc/nexus/ca.pem"; }}
        keepalive 15 {}
    }}
}}
routing {{ final "ov"; }}
)kdl", seconds));
            require(parsed && parsed->endpoints.size() == 1, "KDL parses without executing OpenVPN");
            auto profile = prepare_ovpn(parsed->endpoints.front());
            if (seconds > 86400) require(!profile, "reject OpenVPN timeout over 24h at plugin setup");
            else require(profile && profile->ping_s == 15 && profile->restart_s == seconds, "OpenVPN KDL keepalive timeout");
        }

        auto cfg = config::parse_kdl(
            "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n"
            "outbounds {\n  outbound \"direct\" type=\"direct\"\n"
            "  outbound \"sel\" type=\"selector\" { members \"ov-crypt\" \"ov-auth\" \"oc-dtls\"; }\n}\n"
            "endpoints {\n"
            "  endpoint \"ov-crypt\" type=\"openvpn-client\" {\n    server host=\"vpn.example\" port=1194\n"
            "    static-key-file \"/etc/nexus/ta.key\"\n    tls-auth-mode \"tls-crypt\"\n"
            "    tls { server-name \"vpn.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "  endpoint \"ov-auth\" type=\"openvpn-client\" {\n    server host=\"vpn.example\" port=1195\n"
            "    static-key-file \"/etc/nexus/ta.key\"\n    tls-auth-mode \"tls-auth\"\n    key-direction 1\n    tls-auth-sha1 #true\n"
            "    tls { server-name \"vpn.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "  endpoint \"oc-dtls\" type=\"openconnect\" {\n    server host=\"gw.example\" port=443\n"
            "    dtls #true\n    dtls-fallback #false\n    authentication cookie-file=\"/etc/nexus/oc.ck\"\n"
            "    tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "}\nrouting { final \"sel\"; }\n");
        require(cfg.has_value(), cfg ? "ok" : "OpenVPN/OpenConnect KDL parse: " + cfg.error());
        require(cfg->endpoints.size() == 3, "three VPN endpoints");
        auto crypt = prepare_ovpn(cfg->endpoints[0]);
        auto auth = prepare_ovpn(cfg->endpoints[1]);
        require(crypt && auth && crypt->protection == ovpn::Protection::tls_crypt &&
                auth->protection == ovpn::Protection::tls_auth && auth->direction == ovpn::KeyDirection::client_1 &&
                auth->sha1 && auth->static_key && auth->static_key == crypt->static_key,
                "OpenVPN KDL tls-crypt/tls-auth fields");
        auto oc = prepare_openconnect(cfg->endpoints[2]);
        require(oc && oc->dtls && !oc->fallback && oc->cookie == "cookie-value", "OpenConnect KDL and cookie file");
        constexpr std::string_view pfx = "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n";
        // Legacy outbound type="openvpn" / "openconnect" must be rejected!
        require(!config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; outbound \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n").has_value(),
            "reject legacy outbound type=openconnect");
        // Modern KDL accepts mTLS client-cert-file/client-key-file on openconnect endpoint.
        auto mtls_cfg = config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; client-cert-file \"/etc/nexus/cli.crt\"; client-key-file \"/etc/nexus/cli.key\"; }; }; }\nrouting { final \"oc\"; }\n");
        require(mtls_cfg && std::get<config::OpenConnectEndpoint>(mtls_cfg->endpoints[0].config).client_cert_file == "/etc/nexus/cli.crt",
            "OpenConnect endpoint mTLS client-cert-file parsed");
        require(prepare_openconnect(mtls_cfg->endpoints.front()) != nullptr, "OpenConnect certificate-only auth");
        // The trusted plugin setup applies strict DTLS policy after host dependency resolution.
        auto layered = config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; outbound \"hop\" type=\"socks5\" { server host=\"127.0.0.1\" port=1081; }; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; dtls #true; dtls-fallback #false; detour \"hop\"; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n");
        require(layered && !prepare_openconnect(layered->endpoints.front(), "dtls-fallback"),
                "reject OpenConnect TCP detour with strict DTLS");
        auto direct = config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; dtls #true; dtls-fallback #false; detour \"direct\"; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n");
        require(direct && prepare_openconnect(direct->endpoints.front()), "allow direct detour with strict DTLS");
    }
}

int main() {
    test_openvpn_tls_auth_and_tls_crypt();
    test_openvpn_push_mtls_and_server();
    ovpn_v2_tests::run_all();
    ovpn_otp_dns_tests::run_all();
    ovpn_r2_proto_tests::run_all();
    oc_test::run_transport();
    test_kdl_openvpn_and_openconnect_config();
    std::cout << "openvpn_openconnect_unit: ALL PASSED\n";
    return 0;
}
