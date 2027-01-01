#include "../include/nexus/protocol_ip.h"
import std;
import packet;
import plugin.openvpn.session;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.http;
import plugin.openconnect.xml;
import plugin.openconnect.cstp;
import plugin.openconnect.port;
import plugin.openconnect.stream;
import relay.plugin_keys;
import relay.reverse_tunnel;
import packet.bridge;

#include "openconnect_test_io.hpp"

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

int main() {
    // 1. OpenVPN control packet wire + HKDF + AEAD DataChannel + replay + reconnect
    {
        ovpn::ControlPacket reset_req{
            .opcode = ovpn::Opcode::control_hard_reset_client_v2,
            .key_id = 1,
            .session_id = 0x1122334455667788ull,
            .acks = {1, 2},
            .remote_session_id = 0x8877665544332211ull,
            .packet_id = 7,
            .payload = {0xaa, 0xbb, 0xcc},
        };
        auto wire = ovpn::encode_control_packet(reset_req);
        require(wire);
        auto decoded = ovpn::decode_control_packet(*wire);
        require(decoded && decoded->opcode == reset_req.opcode && decoded->key_id == 1 &&
                decoded->session_id == reset_req.session_id);
        require(decoded->acks == reset_req.acks && decoded->remote_session_id == reset_req.remote_session_id);
        require(decoded->packet_id == 7 && decoded->payload == reset_req.payload);

        auto const& keys = *relay::plugin::key_services();
        std::array<std::uint8_t, 48> pre_master{};
        std::array<std::uint8_t, 32> cr1{}, sr1{}, cr2{}, sr2{};
        pre_master[0] = 0x42; cr1[0] = 0x11; sr1[0] = 0x22; cr2[0] = 0x33; sr2[0] = 0x44;
        auto km_cli = ovpn::derive_key_method2_keys(keys, pre_master, cr1, sr1, cr2, sr2, 0x101, 0x202, false);
        auto km_srv = ovpn::derive_key_method2_keys(keys, pre_master, cr1, sr1, cr2, sr2, 0x101, 0x202, true);
        require(km_cli && km_srv);
        for (auto cipher : {ovpn::Cipher::aes_256_gcm, ovpn::Cipher::chacha20_poly1305}) {
            ovpn::DataChannel cli(keys), srv(keys);
            require(cli.init(cipher, *km_cli, 0x001234u, 2));
            require(srv.init(cipher, *km_srv, 0x001234u, 2));
            std::vector<std::uint8_t> msg{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4};
            std::vector<std::uint8_t> packet(msg.size() + cli.overhead()), plain(msg.size());
            require(cli.seal_data_to(packet, msg) == packet.size());
            require(srv.open_data_to(plain, packet, 3) == msg.size() && plain == msg);
            require(!srv.open_data_to(plain, packet, 4));
            require(cli.seal_data_to(packet, msg) == packet.size());
            packet.back() ^= 0xff;
            require(!srv.open_data_to(plain, packet, 5));
            packet.back() ^= 0xff;
            require(srv.open_data_to(plain, packet, 6) == msg.size() && plain == msg);
        }
    }

    // 2. XML auth, CSTP packet framing, fragmented reads and disconnect.
    {
        using namespace openconnect;
        oc_test::Fixture f;
        std::string xml;
        write_auth_request(xml, {.host = "gw.example.com", .agent = "AnyConnect", .username = "alice",
                                 .password = "s&p<1>", .group = "eng", .step = AuthStep::primary});
        require(xml.contains("s&amp;p&lt;1&gt;"));
        Authentication auth(f.keys);
        require(parse_auth(auth, R"(<config-auth><auth id="success"/><session-token>tok-abc</session-token><banner>Welcome</banner></config-auth>)"));
        require(auth.cookie == "tok-abc" && auth.banner == "Welcome");
        std::string request;
        write_connect_request(request, "gw.example.com", "AnyConnect", auth.cookie, 1380, {});
        require(request.contains("Cookie: webvpn=tok-abc"));
        Negotiation conn;
        require(conn.parse(f.profile, "HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.99.0.5\r\n"
                                     "X-CSTP-MTU: 1360\r\nX-DTLS-Session-ID: deadbeef\r\n\r\n"));
        require(conn.ipv4.address.family == 4 && conn.ipv4.address.bytes[3] == 5 &&
                conn.mtu == 1360 && conn.session == "deadbeef");
        Negotiation disabled;
        require(disabled.parse(f.profile, "HTTP/1.1 200 OK\r\nX-CSTP-DPD: disabled\r\nX-CSTP-Keepalive: DISABLED\r\n"
                                          "X-DTLS-DPD: Disabled\r\nX-DTLS-Keepalive: disabled\r\n\r\n"));
        require(!disabled.dpd && !disabled.keepalive && disabled.dtls_dpd == 0 && !disabled.dtls_keepalive);
        CstpTimers timers;
        timers.start(disabled, 0);
        std::uint64_t next = never;
        auto event = timers.poll(1000000, true, next);
        require(event && !*event && next == never);
        Bytes pl{0x45, 20, 30, 40};
        auto wire = oc_test::frame(CstpType::data, pl);
        auto partial = decode_frame(View(wire).first(4));
        require(!partial && partial.error() == Error::incomplete);
        auto decoded = decode_frame(wire);
        require(decoded && decoded->type == CstpType::data && std::ranges::equal(decoded->payload, pl));

        f.revision = 1;
        Port port{f.profile, f.host, 1, 1};
        Stream stream(port);
        stream.start(f.tls, View(wire).first(4), 0);
        f.read_tls.deliver(View(wire).subspan(4));
        require(f.delivered.size() == 1 && f.delivered.front() == pl);
        Bytes probe{1, 2};
        f.read_tls.deliver(oc_test::frame(CstpType::dpd_req, probe));
        require(std::ranges::equal(f.write_tls.output, oc_test::frame(CstpType::dpd_resp, probe)));
        f.write_tls.written();
        f.read_tls.deliver(oc_test::frame(CstpType::disconnect));
        require(f.failed && !port.active());
        stream.stop();
        f.drain();
        require(f.closed_tls);
    }

    // 3. Reverse tunnel multiplexing + half-close + heartbeat + reconnect
    {
        relay::reverse_tunnel::TunnelSession hub("edge-secret-token", 8);
        auto bad_ack = hub.handle_register("wrong", 1000);
        require(bad_ack.payload.size() == 1 && bad_ack.payload[0] == 0 && !hub.registered());
        auto ok_ack = hub.handle_register("edge-secret-token", 1000);
        auto ack_wire = *relay::reverse_tunnel::encode_frame(ok_ack);
        auto [ack_dec, nbytes] = *relay::reverse_tunnel::decode_frame(ack_wire);
        require(nbytes == ack_wire.size() && ack_dec.payload[0] == 1 && hub.registered());

        require(hub.open_stream(1).has_value() && hub.active_streams() == 1);
        require(hub.on_data(1, 512).has_value());
        require(hub.close_local(1).has_value() && hub.active_streams() == 1);
        require(*hub.on_remote_half_close(1) == true && hub.active_streams() == 0);
        require(!hub.heartbeat_expired(5000, std::chrono::milliseconds{10000}));
        require(hub.heartbeat_expired(15000, std::chrono::milliseconds{10000}));
        hub.reset_all_for_reconnect();
        require(!hub.registered() && hub.active_streams() == 0);
    }

    // 4. L3 physical bridge: IPv4 TTL/checksum, IPv6 hop-limit, loop/MTU/link-local drops
    {
        packet::bridge::Layer3Bridge bridge({.tun_interface = "nexus-tun0", .physical_interface = "eth0", .mtu = 1400});
        std::array<std::uint8_t, 12> udp_pl{1, 2, 3, 4};
        auto udp4 = *packet::make_udp4({10, 0, 0, 2}, {93, 184, 216, 34}, 5000, 443, udp_pl, 1400);
        auto initial_ttl = udp4[8];
        auto fwd4 = *bridge.forward(packet::bridge::Direction::tun_to_phys, "nexus-tun0", udp4);
        require(fwd4[8] == initial_ttl - 1);
        require(packet::parse_udp4(fwd4).has_value());

        auto loop_err = bridge.forward(packet::bridge::Direction::tun_to_phys, "eth0", udp4);
        require(!loop_err && loop_err.error() == packet::bridge::ForwardError::loop_detected);

        auto ttl1 = udp4;
        ttl1[8] = 1;
        require(bridge.forward(packet::bridge::Direction::tun_to_phys, "nexus-tun0", ttl1).error()
               == packet::bridge::ForwardError::ttl_expired);

        auto link_local_v4 = *packet::make_udp4({169, 254, 1, 2}, {8, 8, 8, 8}, 1000, 53, udp_pl, 1400);
        require(bridge.forward(packet::bridge::Direction::tun_to_phys, "nexus-tun0", link_local_v4).error()
               == packet::bridge::ForwardError::link_local_blocked);

        std::vector<std::uint8_t> pkt6(48, 0);
        pkt6[0] = 0x60; pkt6[7] = 64; pkt6[8] = 0x20; pkt6[24] = 0x26;
        auto fwd6 = *bridge.forward(packet::bridge::Direction::phys_to_tun, "eth0", pkt6);
        require(fwd6[7] == 63);
        require(bridge.stats().forwarded_v4 == 1 && bridge.stats().forwarded_v6 == 1);
    }

    std::println("vpn-reverse-tunnel-bridge-unit passed");
    return 0;
}
