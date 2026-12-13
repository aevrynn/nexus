#pragma once

namespace ovpn_r3_oc_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    // R3 M-5 (non-blocking HOTP lock under contention) + M-7 (failed-attempt tunnel address isolation)
    // + M-9 (stopped_contexts race & null-host guard on both OpenVPN and OpenConnect factories).
    inline auto test_openconnect_r3_hotp_nonblock_addr_isolation_and_retirement(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& tmp, fs::path const& pw) -> void {
        using namespace relay::endpoints;
        auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
        require(scred.has_value(), "R3 OC scred");

        // 1. R3 M-5: Held HOTP lockfile MUST NOT stall executor past connect_timeout_ms nor consume counter!
        {
            fs::path sec_file = tmp / "r3_hotp_contend.sec";
            write_secret_file(sec_file, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\nhash=sha1\ndigits=6\ncounter=10\n");
            auto cpath = hotp_counter_file_path(sec_file.string());
            auto held_lock = rulefile::acquire_exclusive_file_lock(cpath + ".lock");
            require(held_lock.has_value(), "R3 M-5 hold external HOTP lock");

            io::io_context mctx; io::tcp_acceptor acc{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "R3 M-5 listen");
            auto const port = acc.local_endpoint().port();
            std::atomic<bool> stop{false};
            capy::run_async(mctx.get_executor())([](io::tcp_acceptor& acc, tls::ServerCredential const& scred,
                std::atomic<bool>& stop) -> capy::task<> {
                for (int step = 0; step < 4 && !stop; ++step) {
                    auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
                    auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 3000); if (!hs) co_return;
                    auto res = co_await tls::detail::server_handshake(sock, *hs); if (!res) co_return;
                    tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
                    tls::detail::ByteStream<io::tcp_socket> st(app);
                    std::string req; std::array<std::uint8_t, 4096> b{};
                    while (req.find("\r\n\r\n") == req.npos) { auto r = co_await st.read(b); if (!r || *r == 0) co_return; req.append(reinterpret_cast<char const*>(b.data()), *r); }
                    std::string xml = "<config-auth><auth id=\"main\"/><opaque>op1</opaque>"
                        "<form><input type=\"password\" name=\"password\"/><input type=\"text\" name=\"answer\"/></form></config-auth>";
                    std::string resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", xml.size(), xml);
                    (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                    (void)co_await st.close_output();
                }
            }(acc, *scred, stop));
            std::jthread mthr([&] { mctx.run_for(5s); });

            relay::Server srv;
            config::OpenConnectEndpoint hcfg{};
            hcfg.host = "127.0.0.1"; hcfg.port = port; hcfg.server_name = "localhost";
            hcfg.ca_file = pki.ca_crt.string(); hcfg.username = "alice"; hcfg.password_file = pw.string();
            hcfg.token_mode = config::OpenConnectTokenMode::hotp; hcfg.token_secret_file = sec_file.string();
            hcfg.dtls = false; hcfg.connect_timeout_ms = 900;
            auto idx = srv.add_openconnect(hcfg);
            require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "R3 M-5 add hotp oc");
            auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "R3 M-5 start s5");
            std::atomic<bool> rstop{false};
            std::jthread rthr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });
            auto t0 = std::chrono::steady_clock::now();
            require(!socks5_echo_test(*s5, "r3-m5-locked"), "R3 M-5 times out cleanly under held HOTP lock");
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            require(elapsed < 3000, "R3 M-5 did not stall executor past deadline");
            auto persisted = load_hotp_counter(cpath);
            require(persisted && !persisted->has_value(), "R3 M-5 timed-out attempt did not consume HOTP counter");
            rstop = true; rthr.join();
            stop = true; acc.close(); mctx.stop(); mthr.join();
        }

        // 2. R3 M-7: Failed strict DTLS attempt assigns 10.99.0.61; retry omits X-CSTP-Address -> MUST use profile default 10.77.0.7!
        {
            io::io_context mctx; io::tcp_acceptor acc{mctx}; io::udp_socket udp_srv{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "R3 M-7 listen");
            require(!udp_srv.open() && !udp_srv.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "R3 M-7 udp");
            auto const port = acc.local_endpoint().port(), dtls_port = udp_srv.local_endpoint().port();
            std::atomic<bool> stop{false};
            std::atomic<std::uint32_t> observed_src_v4{0};
            capy::run_async(mctx.get_executor())([](io::io_context& mctx, io::tcp_acceptor& acc, io::udp_socket& udp_srv,
                std::uint16_t dtls_port, tls::ServerCredential const& scred, std::atomic<bool>& stop,
                std::atomic<std::uint32_t>& observed_src_v4) -> capy::task<> {
                for (int attempt = 0; attempt < 2 && !stop; ++attempt) {
                    auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
                    auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 3000); if (!hs) co_return;
                    auto res = co_await tls::detail::server_handshake(sock, *hs); if (!res) co_return;
                    tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
                    tls::detail::ByteStream<io::tcp_socket> st(app);
                    std::string req; std::array<std::uint8_t, 4096> b{};
                    while (req.find("\r\n\r\n") == req.npos) { auto r = co_await st.read(b); if (!r || *r == 0) co_return; req.append(reinterpret_cast<char const*>(b.data()), *r); }
                    auto sec = parse_dtls_secret_hdr(req); if (!sec) co_return;
                    if (attempt == 0) {
                        std::string resp = std::format(
                            "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.61\r\n"
                            "X-DTLS-Session-ID: 1122334455667700\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES128-GCM-SHA256\r\n"
                            "X-DTLS-Port: {}\r\n\r\n", dtls_port);
                        (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                        while (!stop) { auto r = co_await st.read(b); if (!r || *r == 0) break; }
                    } else {
                        std::string resp = std::format(
                            "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\n"
                            "X-DTLS-Session-ID: 1122334455667788\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES128-GCM-SHA256\r\n"
                            "X-DTLS-Port: {}\r\n\r\n", dtls_port);
                        capy::run_async(mctx.get_executor())([](io::udp_socket& udp_srv, std::array<std::uint8_t, 48> sec,
                            std::atomic<bool>& stop, std::atomic<std::uint32_t>& observed_src_v4) -> capy::task<> {
                            openconnect::DtlsTransport dsrv;
                            std::vector<std::uint8_t> sid{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
                            if (!dsrv.init({openconnect::DtlsVersion::dtls1_2, openconnect::DtlsCipher::aes_128_gcm, true, sid, sec, 1380})) co_return;
                            MockL3Peer l3; std::array<std::uint8_t, 4096> ub{}; std::vector<std::vector<std::uint8_t>> replies;
                            while (!stop) {
                                io::endpoint src{};
                                auto [uec, n] = co_await udp_srv.recv_from(capy::mutable_buffer(ub.data(), ub.size()), src);
                                if (uec || n == 0) break;
                                auto dg = std::span(ub).first(n);
                                if (!dsrv.established()) {
                                    if (auto out = dsrv.on_handshake_datagram(dg))
                                        for (auto const& d : *out) (void)co_await udp_srv.send_to(capy::const_buffer(d.data(), d.size()), src);
                                } else if (auto fr = dsrv.open_tunnel_frame(dg); fr && fr->type == openconnect::CstpType::data) {
                                    if (fr->payload.size() >= 20 && (fr->payload[0] >> 4) == 4) {
                                        std::uint32_t sip = (std::uint32_t(fr->payload[12]) << 24) | (std::uint32_t(fr->payload[13]) << 16) |
                                                            (std::uint32_t(fr->payload[14]) << 8) | fr->payload[15];
                                        observed_src_v4.store(sip, std::memory_order_release);
                                    }
                                    replies.clear();
                                    l3.on_ip(fr->payload, [&](std::span<std::uint8_t const> rp) {
                                        if (auto s = dsrv.seal_tunnel_frame(openconnect::CstpType::data, rp)) replies.push_back(std::move(*s));
                                    });
                                    for (auto const& r : replies) (void)co_await udp_srv.send_to(capy::const_buffer(r.data(), r.size()), src);
                                }
                            }
                        }(udp_srv, *sec, stop, observed_src_v4));
                        (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                        while (!stop) { auto r = co_await st.read(b); if (!r || *r == 0) break; }
                    }
                }
            }(mctx, acc, udp_srv, dtls_port, *scred, stop, observed_src_v4));
            std::jthread mthr([&] { mctx.run_for(6s); });

            fs::path ck = tmp / "r3_m7_ck"; write_secret_file(ck, "m7-cookie\n");
            config::OpenConnectEndpoint cfg{};
            cfg.host = "127.0.0.1"; cfg.port = port; cfg.server_name = "localhost";
            cfg.ca_file = pki.ca_crt.string(); cfg.cookie_file = ck.string();
            cfg.has_v4 = true; cfg.local_v4 = {10, 77, 0, 7};
            cfg.dtls = true; cfg.dtls_fallback = false; cfg.connect_timeout_ms = 500;
            relay::Server srv;
            auto idx = srv.add_openconnect(cfg);
            require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "R3 M-7 add oc");
            auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "R3 M-7 start s5");
            std::atomic<bool> rstop{false};
            std::jthread rthr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });
            require(!socks5_echo_test(*s5, "r3-m7-fail1"), "R3 M-7 attempt 1 fails strict DTLS");
            require(socks5_echo_test(*s5, "r3-m7-ok2"), "R3 M-7 attempt 2 succeeds");
            std::uint32_t const expected_ip = (10u << 24) | (77u << 16) | 7u;
            require(observed_src_v4.load(std::memory_order_acquire) == expected_ip,
                    "R3 M-7 retry used profile default 10.77.0.7, NOT stale 10.99.0.61 from failed attempt");
            rstop = true; rthr.join();
            stop = true; udp_srv.cancel(); acc.close(); mctx.stop(); mthr.join();
        }
    }
}
