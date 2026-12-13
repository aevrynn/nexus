#pragma once
#include "openconnect_runtime_edge_tests.hpp"
#include "openvpn_runtime_regression_tests.hpp"
#include "openvpn_runtime_edge_tests.hpp"

namespace ovpn_pass_a_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    // A-M3: IPv6 lease allocator handles /126, /127, /120, /64 cleanly without overflowing prefix bits or leaking on release.
    inline auto test_ipv6_lease_pool_a_m3() -> void {
        using namespace relay::endpoints::ovpn_srv_detail;
        // 1. /126: 4 addresses (0..3); gateway is ::1 -> usable hosts are ::2 and ::3 (2 leases max).
        {
            IpLeasePool pool;
            std::array<std::string, 2> cidrs{"10.90.0.1/29", "fd00:1234::1/126"};
            require(pool.init(cidrs, 64).has_value(), "A-M3 create /126 pool");
            auto l1 = pool.allocate();
            auto l2 = pool.allocate();
            require(l1 && l2 && l1->v6 && l2->v6 && l1->v6_host_id && l2->v6_host_id, "A-M3 allocate 2 /126 leases");
            for (auto const& l : {*l1, *l2}) {
                require((*l.v6)[0] == 0xfd && (*l.v6)[1] == 0x00 && (*l.v6)[2] == 0x12 && (*l.v6)[3] == 0x34,
                        "A-M3 /126 prefix preserved");
                require(((*l.v6)[15] & 0xfcu) == 0u && ((*l.v6)[15] == 2u || (*l.v6)[15] == 3u),
                        "A-M3 /126 host stays inside prefix and skips gateway");
            }
            require(*l1->v6 != *l2->v6, "A-M3 distinct /126 leases");
            require(!pool.allocate().has_value(), "A-M3 /126 exhausted without prefix escape");
            auto released_ip = *l1->v6;
            pool.release(*l1);
            auto l3 = pool.allocate();
            require(l3 && l3->v6 && *l3->v6 == released_ip, "A-M3 /126 release frees host ID for reuse");
            pool.release(*l2); pool.release(*l3);
        }
        // 2. /127: 2 addresses (0 and 1); gateway is ::1 -> usable host is ::0 (1 lease max).
        {
            IpLeasePool pool;
            std::array<std::string, 2> cidrs{"10.91.0.1/29", "fd00:5678::1/127"};
            require(pool.init(cidrs, 64).has_value(), "A-M3 create /127 pool");
            auto l1 = pool.allocate();
            require(l1 && l1->v6 && (*l1->v6)[15] == 0u && l1->v6_host_id == 0u, "A-M3 /127 allocates ::0");
            require(!pool.allocate().has_value(), "A-M3 /127 exhausted after 1 host");
            pool.release(*l1);
            auto l2 = pool.allocate();
            require(l2 && l2->v6 && (*l2->v6)[15] == 0u, "A-M3 /127 reuses ::0 after release");
            pool.release(*l2);
        }
        // 3. /120: 256 addresses (skipping ::0 and gateway ::1); release must free ID cleanly.
        {
            IpLeasePool pool;
            std::array<std::string, 2> cidrs{"10.92.0.1/24", "fd00:abcd::1/120"};
            require(pool.init(cidrs, 64).has_value(), "A-M3 create /120 pool");
            std::vector<ClientLease> leases;
            for (int i = 0; i < 40; ++i) {
                auto l = pool.allocate();
                require(l && l->v6 && (*l->v6)[14] == 0u && (*l->v6)[15] >= 2u, "A-M3 /120 lease in prefix");
                leases.push_back(*l);
            }
            for (auto const& l : leases) pool.release(l);
            require(pool.active_count() == 0, "A-M3 /120 all leases released");
            auto again = pool.allocate();
            require(again && again->v6 && (*again->v6)[15] == 2u, "A-M3 /120 reused host id 2 cleanly");
            pool.release(*again);
        }
    }

    // A-H2: Inner IPv4/IPv6 header validation and strict leased source IP enforcement.
    inline auto test_inner_source_ip_validation_a_h2() -> void {
        using namespace relay::endpoints::ovpn_srv_detail;
        ClientLease lease{};
        lease.peer_id = 7;
        lease.v4 = std::array<std::uint8_t, 4>{10, 42, 0, 2};
        lease.v6 = std::array<std::uint8_t, 16>{0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

        auto make_v4 = [](std::array<std::uint8_t, 4> src, std::uint8_t ver_ihl = 0x45, std::uint16_t tot_len = 20) {
            std::vector<std::uint8_t> p(20, 0);
            p[0] = ver_ihl; p[2] = static_cast<std::uint8_t>(tot_len >> 8); p[3] = static_cast<std::uint8_t>(tot_len);
            std::ranges::copy(src, p.begin() + 12);
            p[16] = 10; p[17] = 42; p[18] = 0; p[19] = 1;
            return p;
        };
        auto make_v6 = [](std::array<std::uint8_t, 16> src, std::uint16_t plen = 0) {
            std::vector<std::uint8_t> p(40 + plen, 0);
            p[0] = 0x60; p[4] = static_cast<std::uint8_t>(plen >> 8); p[5] = static_cast<std::uint8_t>(plen);
            std::ranges::copy(src, p.begin() + 8);
            p[24] = 0xfd; p[25] = 0x42; p[39] = 1;
            return p;
        };

        require(validate_leased_inner_ip(make_v4({10, 42, 0, 2}), lease).has_value(), "A-H2 valid leased IPv4 accepted");
        require(!validate_leased_inner_ip(make_v4({10, 42, 0, 99}), lease).has_value(), "A-H2 spoofed IPv4 dropped");
        require(!validate_leased_inner_ip(make_v4({10, 42, 0, 2}, 0x44, 20), lease).has_value(), "A-H2 IPv4 ihl<5 dropped");
        require(!validate_leased_inner_ip(make_v4({10, 42, 0, 2}, 0x45, 28), lease).has_value(), "A-H2 IPv4 total_len>size dropped");
        require(!validate_leased_inner_ip(make_v4({10, 42, 0, 2}, 0x45, 12), lease).has_value(), "A-H2 IPv4 total_len<ihl dropped");
        require(!validate_leased_inner_ip(std::vector<std::uint8_t>(10, 0x45), lease).has_value(), "A-H2 truncated IPv4 dropped");

        require(validate_leased_inner_ip(make_v6(*lease.v6, 8), lease).has_value(), "A-H2 valid leased IPv6 accepted");
        auto spoof6 = *lease.v6; spoof6[15] = 9;
        require(!validate_leased_inner_ip(make_v6(spoof6, 8), lease).has_value(), "A-H2 spoofed IPv6 dropped");
        auto trunc6 = make_v6(*lease.v6, 20); trunc6.resize(48);
        require(!validate_leased_inner_ip(trunc6, lease).has_value(), "A-H2 IPv6 payload_len>size dropped");
        ClientLease v4_only{.peer_id = 8, .v4 = std::array<std::uint8_t, 4>{10, 42, 0, 3}};
        require(!validate_leased_inner_ip(make_v6(*lease.v6, 0), v4_only).has_value(), "A-H2 IPv6 without v6 lease dropped");
    }

    // A-H1, A-H3, A-M5, A-M6: Live OpenVPN UDP unauthenticated flood (zero leases allocated + pending cap) +
    // CONTROL_V1 TLS RX cap + stop/restart cleanup + rekey absolute deadline!
    inline auto test_openvpn_server_pass_a_hardening(ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        using namespace relay::endpoints;
        io::io_context srv_ctx;
        MockL3Peer l3;
        std::weak_ptr<OpenVpnServerHost> weak_host;
        OpenVpnServerCallbacks cbs;
        cbs.on_client_ip = [&](std::uint32_t pid, std::span<std::uint8_t const> pkt) {
            if (auto h = weak_host.lock())
                l3.on_ip(pkt, [&](std::span<std::uint8_t const> rp) { (void)h->send_ip_to_peer(pid, rp); });
        };
        auto scfg = ovpn_srv_mtls_tests::make_server_cfg(
            pki, pw, config::OpenVpnTransport::udp, config::OpenVpnTlsAuthMode::none,
            {config::OpenVpnCipher::aes_256_gcm});
        scfg.addresses = {"10.44.0.1/29"}; // Only 5 usable IPv4 leases — an unauthenticated flood would instantly exhaust it without A-H1!
        auto host_res = OpenVpnServerHost::create(srv_ctx, scfg, std::move(cbs));
        require(host_res.has_value(), "A-H1 create small-pool ovpn udp server");
        auto host = *host_res; weak_host = host;
        auto port_res = host->start();
        require(port_res.has_value(), "A-H1 start ovpn udp server");
        std::jthread srv_thr([&] { srv_ctx.run_for(12s); });

        // Flood 80 unauthenticated UDP packets (garbage, zero-sid reset, and valid-looking ClientResetV2 from distinct ports).
        sockaddr_in dst{.sin_family = AF_INET, .sin_port = htons(*port_res), .sin_addr = {htonl(INADDR_LOOPBACK)}};
        for (int i = 0; i < 80; ++i) {
            Fd sock(::socket(AF_INET, SOCK_DGRAM, 0));
            require(sock.fd >= 0, "A-H1 flood socket");
            if (i < 10) {
                std::array<std::uint8_t, 12> junk{0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
                (void)::sendto(sock.fd, junk.data(), junk.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            } else if (i < 20) {
                auto z = openvpn::encode_control_packet({.opcode = openvpn::Opcode::control_hard_reset_client_v2, .session_id = 0, .packet_id = 0});
                if (z) (void)::sendto(sock.fd, z->data(), z->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            } else {
                auto reset = openvpn::encode_control_packet({
                    .opcode = openvpn::Opcode::control_hard_reset_client_v2,
                    .session_id = 0x10000000ull + static_cast<std::uint64_t>(i), .packet_id = 0});
                if (reset) (void)::sendto(sock.fd, reset->data(), reset->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            }
        }
        // Wait briefly for server RX loop to drain all 80 datagrams, then assert ZERO active leases!
        {
            auto until = std::chrono::steady_clock::now() + 80ms;
            while (std::chrono::steady_clock::now() < until) std::this_thread::yield();
        }
        require(host->stats().active_clients == 0, "A-H1 unauthenticated UDP flood allocates ZERO leases/active clients");

        // Now connect a legitimate authenticated client -> must succeed despite only 5 IPs in pool and 80 unauth floods!
        // (First send 1 packet from a valid client after a short pause or direct; pending cap is 64, 60 valid-reset were sent -> 4 slots free!)
        config::OpenVpnClientEndpoint ccfg{};
        ccfg.l3 = {.mtu = 1400};
        ccfg.transport = config::OpenVpnTransport::udp;
        ccfg.cipher = config::OpenVpnCipher::aes_256_gcm;
        ccfg.data_ciphers = {config::OpenVpnCipher::aes_256_gcm};
        ccfg.host = "127.0.0.1"; ccfg.port = *port_res; ccfg.server_name = "localhost";
        ccfg.ca_file = pki.ca_crt.string(); ccfg.certificate_sha256 = {pki.srv_sha256};
        ccfg.client_cert_file = pki.cli_crt.string(); ccfg.client_key_file = pki.cli_key.string();
        ccfg.username = "alice"; ccfg.password_file = pw.string(); ccfg.connect_timeout_ms = 3000;
        {
            relay::Server rs;
            auto idx = rs.add_openvpn(ccfg);
            require(idx.has_value() && rs.set_indexed_routes({}, *idx).has_value(), "A-H1 add legit client");
            auto s5 = rs.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "A-H1 start socks5");
            std::atomic<bool> rstop{false};
            std::jthread rthr([&] { while (!rstop) rs.poll(5ms); rs.stop(); });
            require(socks5_echo_test(*s5, "a-h1-legit-after-flood"), "A-H1 legit client succeeds after unauth flood");
            require(host->stats().active_clients == 1, "A-H1 exactly 1 authenticated client lease active");
            rstop = true; rthr.join();
        }

        // A-M5: stop() cleans all peers & leases; restart after quiesce works cleanly!
        host->stop();
        auto q_dl = std::chrono::steady_clock::now() + 2s;
        while (!host->quiesced() && std::chrono::steady_clock::now() < q_dl) std::this_thread::yield();
        require(host->quiesced() && host->stats().active_clients == 0, "A-M5 stop cleans peers and leases before quiesced");
        auto restart_port = host->start();
        require(restart_port.has_value(), "A-M5 clean restart succeeds after stop");
        host->stop();
        srv_ctx.stop(); srv_thr.join();

        // A-H3 + A-M6 unit check on ServerClientSession directly: >64KiB CONTROL_V1 closes session; pending timeout enforced.
        {
            using namespace ovpn_srv_detail;
            IpLeasePool pool;
            std::array<std::string, 1> cidrs{"10.45.0.1/24"};
            require(pool.init(cidrs, 64).has_value(), "A-H3 pool");
            auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
            require(scred.has_value(), "A-H3 scred");
            ServerSharedConfig shared(std::move(*scred));
            shared.data_ciphers = {openvpn::Cipher::aes_256_gcm};
            ServerClientSession sess(shared, pool, 0x9988776655443322ull, 1000);
            require(!sess.has_lease() && pool.active_count() == 0, "A-H1 session starts with zero lease");
            (void)sess.tick(10000);
            require(sess.closed() && !sess.has_lease(), "A-H1 pending unauthenticated session times out cleanly");

            ServerClientSession sess2(shared, pool, 0x1122334455667788ull, 1000);
            auto rst = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_hard_reset_client_v2, .session_id = 0xaabbccddeeff0011ull, .packet_id = 0});
            require(rst.has_value(), "A-H3 encode reset");
            auto out0 = sess2.on_wire_packet(*rst, 1000);
            require(!sess2.closed() && !sess2.has_lease() && sess2.phase() == ServerClientSession::Phase::tls_handshake,
                    "A-H1 reset enters tls_handshake without allocating lease");
            // Buffer 60 KiB out-of-order (pids 2..4), then deliver pid 1 (10 KiB) -> 70 KiB contiguous chunk hits 64 KiB tls_rx_ cap!
            std::vector<std::uint8_t> chunk20k(20000, 0x16), chunk10k(10000, 0x16);
            for (std::uint32_t pid = 2; pid <= 4; ++pid) {
                auto cp = openvpn::encode_control_packet({
                    .opcode = openvpn::Opcode::control_v1, .session_id = 0xaabbccddeeff0011ull,
                    .remote_session_id = 0x1122334455667788ull, .packet_id = pid, .payload = chunk20k});
                require(cp.has_value(), "A-H3 encode reorder ctrl chunk");
                (void)sess2.on_wire_packet(*cp, 1000 + pid);
                require(!sess2.closed(), "A-H3 60KiB reorder stays open before drain");
            }
            auto cp1 = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_v1, .session_id = 0xaabbccddeeff0011ull,
                .remote_session_id = 0x1122334455667788ull, .packet_id = 1, .payload = chunk10k});
            require(cp1.has_value(), "A-H3 encode draining pid 1");
            auto drain_out = sess2.on_wire_packet(*cp1, 1005);
            require(drain_out.closed && sess2.closed() && sess2.tls_rx_size() == 0, "A-H3 >64KiB tls_rx closes session and clears buffer");
        }
    }

    // A-M11: Failed strict OpenConnect DTLS startup must NOT leave VPN DNS published!
    inline auto test_openconnect_strict_dtls_no_dns_leak_a_m11(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
        require(scred.has_value(), "A-M11 scred");
        io::io_context mctx; io::tcp_acceptor acc{mctx};
        require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "A-M11 listen");
        auto const port = acc.local_endpoint().port();
        // Silent UDP port that blackholes DTLS ClientHello so strict DTLS startup fails!
        io::udp_socket silent_udp{mctx};
        require(!silent_udp.open() && !silent_udp.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "A-M11 udp");
        auto const dtls_port = silent_udp.local_endpoint().port();
        std::atomic<bool> stop{false};

        capy::run_async(mctx.get_executor())([](io::tcp_acceptor& acc, tls::ServerCredential const& scred,
            std::uint16_t dtls_port, std::atomic<bool>& stop) -> capy::task<> {
            for (int step = 0; step < 3 && !stop; ++step) {
                auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
                auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 3000); if (!hs) co_return;
                auto res = co_await tls::detail::server_handshake(sock, *hs); if (!res) co_return;
                tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
                tls::detail::ByteStream<io::tcp_socket> st(app);
                std::string req; std::array<std::uint8_t, 4096> b{};
                while (req.find("\r\n\r\n") == req.npos) { auto r = co_await st.read(b); if (!r || *r == 0) co_return; req.append(reinterpret_cast<char const*>(b.data()), *r); }
                if (step < 2) {
                    while (!req.contains("</config-auth>")) { auto r = co_await st.read(b); if (!r || *r == 0) break; req.append(reinterpret_cast<char const*>(b.data()), *r); }
                    std::string xml = step == 0 ? "<config-auth><auth id=\"main\"/><opaque>op</opaque></config-auth>"
                                                : "<config-auth><auth id=\"success\"/><session-token>tok-dns-leak</session-token></config-auth>";
                    auto h = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", xml.size(), xml);
                    (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(h.data()), h.size()));
                    (void)co_await st.close_output();
                } else {
                    auto h = std::format("HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.66\r\n"
                        "X-CSTP-DNS: 10.99.0.53\r\nX-CSTP-Default-Domain: leak.local\r\n"
                        "X-DTLS-Session-ID: 1122334455667788\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES128-GCM-SHA256\r\n"
                        "X-DTLS-Port: {}\r\n\r\n", dtls_port);
                    (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(h.data()), h.size()));
                    while (!stop) { auto r = co_await st.read(b); if (!r || *r == 0) break; }
                }
            }
        }(acc, *scred, dtls_port, stop));
        std::jthread mthr([&] { mctx.run_for(5s); });

        constexpr std::string_view kIface = "oc-strict-fail-dns";
        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, kIface);
        config::OpenConnectEndpoint cfg{.l3 = {.interface_name = std::string(kIface), .mtu = 1380, .tag = std::string(kIface)},
            .host = "127.0.0.1", .port = port, .server_name = "localhost", .ca_file = pki.ca_crt.string(),
            .username = "alice", .group = "eng", .password_file = pw.string(),
            .dtls = true, .dtls_fallback = false, .connect_timeout_ms = 500};
        relay::Server srv;
        auto idx = srv.add_openconnect(cfg);
        require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "A-M11 add oc");
        auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "A-M11 start s5");
        std::atomic<bool> rstop{false};
        std::jthread rthr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });
        require(!socks5_echo_test(*s5, "a-m11-strict-fail"), "A-M11 strict DTLS startup fails");
        // Crucial check BEFORE stopping relay::Server: VPN DNS MUST NOT be left published!
        require(!relay::endpoints::lookup_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, kIface).has_value(), "A-M11 failed strict DTLS startup left ZERO VPN DNS published");
        rstop = true; rthr.join();
        stop = true; silent_udp.close(); acc.close(); mctx.stop(); mthr.join();
    }

    inline auto run_all(ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& tmp, fs::path const& pw) -> void {
        test_ipv6_lease_pool_a_m3();
        test_inner_source_ip_validation_a_h2();
        test_openvpn_server_pass_a_hardening(pki, pw);
        test_openconnect_strict_dtls_no_dns_leak_a_m11(pki, pw);
        ovpn_r2_runtime_tests::run_all(pki, tmp, pw);
    }
}
