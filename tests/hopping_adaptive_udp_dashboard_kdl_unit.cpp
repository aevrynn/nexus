#include "../include/nexus/protocol_quic_profile.h"
import std;
import config;
import config.kdl_common;
import platform.os_fs;
import relay.quic_application_profile;
import relay.quic_application_wire;
import net.datagram_driver;
import quic.datagram_port;
import rules;
import socks5;
import udp;
import corosio;

#include "support/quic_fixture_options.hpp"
namespace {
    int failures = 0;

    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            ++failures;
        }
    }

    auto test_socks5_rejects_legacy_version_and_kdl() -> void {
        std::array<std::uint8_t, 9> legacy_ver{4, 1, 0x00, 0x50, 127, 0, 0, 1, 0};
        expect(socks5::parse_greeting(legacy_ver).status == socks5::Status::invalid_version, "149A: greeting rejects ver 4");
        expect(socks5::parse_request(legacy_ver).status == socks5::Status::invalid_version, "149A: request rejects ver 4");

        auto bad_field = config::parse_kdl(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "direct" type="direct"
                outbound "s5" type="socks5" { server host="127.0.0.1" port=1081; userid "alice"; }
            }
            routing { final "s5"; }
        )");
        expect(!bad_field.has_value(), "149A: reject unsupported userid field on socks5");
    }

    auto test_fixed_udp_kdl() -> void {
        auto ok = config::parse_kdl(R"(
            inbounds {
                inbound "fudp" type="fixed-udp" {
                    listen host="127.0.0.1" port=15353
                    target host="127.0.0.1" port=5353
                    idle-timeout-ms 15000
                }
            }
            outbounds { outbound "direct" type="direct"; }
            routing { final "direct"; }
        )");
        expect(ok.has_value() && ok->inbounds.size() == 1 &&
               ok->inbounds[0].type == config::Inbound::fixed_udp &&
               ok->inbounds[0].fixed_udp && ok->inbounds[0].fixed_udp->target_port == 5353 &&
               ok->inbounds[0].fixed_udp->idle_timeout_ms == 15000,
               "149B: parse fixed-udp inbound");

        auto bad = config::parse_kdl(R"(
            inbounds { inbound "fudp" type="fixed-udp" { listen host="127.0.0.1" port=15353; idle-timeout-ms 500; }; }
            outbounds { outbound "direct" type="direct"; }
            routing { final "direct"; }
        )");
        expect(!bad.has_value(), "149B: reject missing target and low idle-timeout-ms");
    }

    struct MockPort {
        using Failure = quic::DatagramPortError;
        corosio::endpoint last_rx{};
        std::uint16_t primary = 0;
        bool emit_once = true;
        auto request_stop() noexcept -> void {}
        auto stop() noexcept -> void {}
        auto drain() noexcept -> void {}
        auto next_expiry() const noexcept -> net::DatagramDeadline { return std::nullopt; }
        auto expire(net::DatagramClock::time_point) -> std::expected<void, Failure> { return {}; }
        auto transmitted(std::uint64_t, net::DatagramClock::time_point) -> std::expected<void, Failure> { return {}; }
        auto receive(corosio::endpoint const& peer, std::span<std::uint8_t const>, net::DatagramClock::time_point)
            -> std::expected<void, Failure> {
            last_rx = peer;
            return {};
        }
        auto output(std::span<std::uint8_t> buf, net::DatagramClock::time_point)
            -> std::expected<std::optional<net::DatagramOutput>, Failure> {
            if (!emit_once) return std::optional<net::DatagramOutput>{};
            buf[0] = 0x42;
            return std::optional<net::DatagramOutput>{net::DatagramOutput{
                corosio::endpoint{corosio::ipv4_address::loopback(), primary}, 1, 1}};
        }
    };

    auto test_protocol_gaps_kdl_and_hopping() -> void {
        stream_test::Credential file("test-password");
        std::string document = R"(
            inbounds {
                inbound "tr-ws" type="trojan" {
                    listen host="127.0.0.1" port=14443
                    authentication { user "u1" password-file="/tmp/p1"; }
                    tls { certificate-file "/tmp/c.pem"; private-key-file "/tmp/k.pem"; }
                    transport "websocket" { path "/ws"; host "example.com"; }
                }
                inbound "at-grpc" type="anytls" {
                    listen host="127.0.0.1" port=14444
                    authentication { user "u1" password-file="/tmp/p1"; }
                    tls { certificate-file "/tmp/c.pem"; private-key-file "/tmp/k.pem"; }
                    transport "grpc" { service-name "tun"; authority "example.com"; }
                }
            }
            outbounds {
                outbound "direct" type="direct"
                outbound "tr-hu" type="trojan" {
                    server host="127.0.0.1" port=14443
                    authentication { password-file "/tmp/p1"; }
                    tls { server-name "example.com"; ca-file "/tmp/ca.pem"; verify #true; }
                    transport "httpupgrade" { path "/hu"; host "example.com"; }
                }
                outbound "at-ws" type="anytls" {
                    server host="127.0.0.1" port=14444
                    authentication { password-file "/tmp/p1"; }
                    tls { server-name "example.com"; ca-file "/tmp/ca.pem"; verify #true; }
                    transport "websocket" { path "/ws"; host "example.com"; }
                }
                outbound "sn6" type="snell" {
                    server host="127.0.0.1" port=16160
                    version 6
                    psk-file "/tmp/psk"
                }
                outbound "hy2-hop" type="hysteria2" {
                    server host="127.0.0.1" port=20000
                    authentication { password-file "/private/hy2-password"; }
                    tls { server-name "example.com"; ca-file "/tmp/ca.pem"; verify #true; }
                    quic { ports "20001-20005,20010"; hop-interval-ms 1000; }
                }
                outbound "sel" type="selector" {
                    member "tr-hu"; member "at-ws"; member "sn6"; member "hy2-hop";
                    selected "tr-hu"
                }
            }
            routing { final "sel"; }
        )";
        constexpr std::string_view placeholder = "/private/hy2-password";
        document.replace(document.find(placeholder),placeholder.size(),file.path.generic_string());
        auto ok = config::parse_kdl(document);
        expect(ok.has_value(), ok ? "149C: kdl ok" : "149C: kdl failed: " + ok.error());
        if (ok) {
            expect(ok->inbounds[0].admission && ok->inbounds[0].admission->transport && ok->inbounds[0].admission->transport->library == "module:websocket", "149C: trojan ws inbound");
            expect(ok->inbounds[1].admission && ok->inbounds[1].admission->http_tunnel && ok->inbounds[1].admission->http_tunnel->library == "module:grpc", "149C: anytls grpc inbound");
            expect(ok->tcp_proxy_outbounds[0].config.transport && ok->tcp_proxy_outbounds[0].config.transport->library == "module:httpupgrade", "149C: trojan hu outbound");
            expect(ok->tcp_proxy_outbounds[1].config.transport && ok->tcp_proxy_outbounds[1].config.transport->library == "module:websocket", "149C: anytls ws outbound");
            auto const& snell = ok->tcp_proxy_outbounds.at(2).config.plugin;
            expect(snell && snell->library == "module:snell" && snell->options.empty() &&
                   std::ranges::any_of(snell->structured_options.nodes(), [](auto const& node) {
                       return node.name == "version" && config::kdl::integer(node) == 6;
                   }), "149C: snell v6 outbound");
            auto binding = relay::quic_app::Binding::load(ok->quic_app_outbounds.at(0).config);
            expect(binding && (*binding)->settings.path_selection, "149C: hy2 port hopping config");
            if (binding) {
                auto& b = **binding;
                std::uint32_t delay{};
                expect(b.factory->contains_port(b.configuration,20001) &&
                       b.factory->contains_port(b.configuration,20010) &&
                       !b.factory->contains_port(b.configuration,20006) &&
                       b.factory->next_port(b.configuration,0,&delay) && delay == 1000, "149C: hop intervals and membership");
            }
        }

        MockPort mock{};
        mock.primary = 20000;
        auto binding = quic_test::hy2_config(R"(ports "20001-20004"; hop-interval-ms 1000)");
        expect(binding.has_value(), "149C: port hopping profile");
        if (!binding) return;
        relay::quic_app::Wire port(mock,**binding);
        auto start = net::DatagramClock::now();
        expect(port.initialize(mock.primary).has_value(), "149C: wire initialization");
        auto interval = std::chrono::milliseconds(1000);
        auto exp = port.next_expiry();
        expect(exp && *exp >= start + interval && *exp <= net::DatagramClock::now() + interval, "149C: hop expiry scheduled");
        if (!exp) return;
        auto t0 = *exp - interval;
        std::array<std::uint8_t, 64> buf{};
        auto out1 = port.output(buf, t0);
        expect(out1 && *out1, "149C: initial hop");
        if (!out1 || !*out1) return;
        auto p1 = (**out1).peer.port();
        expect(p1 >= 20001 && p1 <= 20004, "149C: initial hop port within range");
        expect(port.expire(*exp).has_value(), "149C: expire triggers hop");
        auto out2 = port.output(buf, *exp);
        expect(out2 && *out2, "149C: second hop");
        if (!out2 || !*out2) return;
        auto p2 = (**out2).peer.port();
        expect(p2 >= 20001 && p2 <= 20004 && p2 != p1, "149C: hopped to a distinct port in range");
        std::array<std::uint8_t, 4> rx{1, 2, 3, 4};
        expect(port.receive(corosio::endpoint{corosio::ipv4_address::loopback(), p2}, rx, t0).has_value(), "149C: receive from hopped port");
        expect(mock.last_rx.port() == 20000, "149C: receive normalizes logical peer port back to primary");
    }

    auto test_adaptive_udp_timeout_and_dashboard_kdl() -> void {
        expect(rules::adaptive_udp_timeout_ms(rules::Protocol::dns, 5353, 60000) == 10000, "149D: dns proto -> 10s");
        expect(rules::adaptive_udp_timeout_ms(std::nullopt, 53, 60000) == 10000, "149D: port 53 -> 10s");
        expect(rules::adaptive_udp_timeout_ms(std::nullopt, 123, 60000) == 10000, "149D: ntp port 123 -> 10s");
        expect(rules::adaptive_udp_timeout_ms(rules::Protocol::stun, 19302, 60000) == 10000, "149D: stun -> 10s");
        expect(rules::adaptive_udp_timeout_ms(rules::Protocol::quic, 8443, 60000) == 30000, "149D: quic -> 30s");
        expect(rules::adaptive_udp_timeout_ms(std::nullopt, 443, 60000) == 30000, "149D: port 443 -> 30s");
        expect(rules::adaptive_udp_timeout_ms(std::nullopt, 9999, 60000) == 60000, "149D: unknown -> fallback 60s");

        // Per-flow idle timeout override on udp::FlowTable
        udp::FlowTable table(udp::Mapping::endpoint_independent, udp::Filtering::endpoint_independent, {16, 8, 60000});
        auto f_dns = table.open_send({{10, 0, 0, 2}, 40001}, {{1, 1, 1, 1}, 53}, 1000);
        auto f_gen = table.open_send({{10, 0, 0, 2}, 40002}, {{1, 1, 1, 1}, 9999}, 1000);
        expect(f_dns && f_gen, "149D: open two UDP NAT flows");
        expect(table.finish_send(f_dns->first, f_dns->second, true, 1000).has_value(), "149D: finish dns send");
        expect(table.finish_send(f_gen->first, f_gen->second, true, 1000).has_value(), "149D: finish gen send");
        expect(table.set_flow_idle_ms(f_dns->first, 10000), "149D: set 10s idle override on dns flow");
        auto exp1 = table.expire(12000);
        expect(exp1 && *exp1 == 1 && table.size() == 1, "149D: dns flow expired at 10s while generic flow stays alive");
        auto exp2 = table.expire(62000);
        expect(exp2 && *exp2 == 1 && table.size() == 0, "149D: generic flow expired at 60s");

        // Removing 6 moves the last slot (4) above its new parent (5).
        std::array<udp::FlowId, 8> ids{};
        udp::Endpoint4 remote{{1, 1, 1, 1}, 53};
        for (unsigned n : {1u, 5u, 2u, 6u, 7u, 3u, 4u}) {
            auto id = table.open({{10, 0, 0, 2}, static_cast<std::uint16_t>(41000 + n)}, remote, 63000);
            expect(id && table.set_flow_idle_ms(*id, n * 100), "insert custom deadline");
            ids[n] = *id;
        }
        expect(table.close(ids[6], 63000).has_value(), "remove interior heap slot");
        expect(table.set_flow_idle_ms(ids[4], 50) && table.set_flow_idle_ms(ids[4], 50) &&
               table.set_flow_idle_ms(ids[1], 800), "shorten, repeat and extend deadlines");
        expect(table.expire(63050) == 1 && !table.set_flow_idle_ms(ids[4], 1) &&
               table.expire(63500) == 3 && table.expire(63800) == 2 && !table.size(),
               "heap positions survive replacement and root removal");

        auto const end = std::numeric_limits<std::uint64_t>::max();
        auto later = table.open({{10, 0, 0, 2}, 42001}, remote, end - 20);
        auto exact = table.open({{10, 0, 0, 2}, 42002}, remote, end - 20);
        expect(later && exact && table.set_flow_idle_ms(*later, 21) && table.set_flow_idle_ms(*exact, 20) &&
               table.expire(end) == 1 && table.close(*later, end).has_value(),
               "overflow deadline cannot hide a reachable deadline");

        // route-options udp-timeout-ms / udp-adaptive-timeout + control dashboard-root KDL
        auto ok = config::parse_kdl(R"(
            control http-listen="127.0.0.1:19090" dashboard-root="/tmp" metrics=#true
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "direct" type="direct"; }
            routing {
                rules sniff-timeout-ms=500 unknown="skip" udp=#true {
                    - action="route-options" udp-adaptive-timeout=#true { network "udp"; }
                    - action="route" to="direct" udp-timeout-ms=12000 { network "udp"; port 5353; }
                }
                final "direct"
            }
        )");
        expect(ok.has_value(), ok ? "149D: kdl ok" : "149D: kdl failed: " + ok.error());
        if (ok) {
            expect(ok->control_http && ok->control_http->dashboard_root == "/tmp", "149D: control dashboard-root parsed");
            expect(ok->ordered_tcp && ok->ordered_tcp->rules.size() == 2 &&
                   ok->ordered_tcp->rules[0].udp_adaptive_timeout &&
                   ok->ordered_tcp->rules[1].udp_timeout_ms == 12000, "149D: udp timeout options parsed");
        }
    }
}

auto main() -> int {
    test_socks5_rejects_legacy_version_and_kdl();
    test_fixed_udp_kdl();
    test_protocol_gaps_kdl_and_hopping();
    test_adaptive_udp_timeout_and_dashboard_kdl();
    if (failures) {
        std::cerr << "hopping-adaptive-udp-dashboard-kdl-unit FAILED (" << failures << " failures)\n";
        return 1;
    }
    std::cout << "hopping-adaptive-udp-dashboard-kdl-unit PASSED\n";
    return 0;
}
