#pragma once

namespace ovpn_r2_oc_runtime_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    inline auto test_openconnect_r2_chunked_retry_and_per_ctx(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        using namespace relay::endpoints;
        auto scred = tls::load_server_credential(pki.srv_crt.string(), pki.srv_key.string());
        require(scred.has_value(), "R2 OC scred");

        // 1. R2 L-2 + r2b2 M-14: Chunked HTTP auth response decoded cleanly + empty search_domains -> is_default=true!
        {
            io::io_context mctx; io::tcp_acceptor acc{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "R2 L-2 listen");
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
                    if (req.starts_with("POST ")) {
                        while (!req.contains("</config-auth>")) { auto r = co_await st.read(b); if (!r || *r == 0) break; req.append(reinterpret_cast<char const*>(b.data()), *r); }
                        std::string p1 = "<config-auth client='vpn' type='complete'>";
                        std::string p2 = "<session-token>chunked-ok-tok</session-token></config-auth>";
                        std::string resp = std::format(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/xml\r\n\r\n"
                            "{:x}\r\n{}\r\n{:x};ext=1\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",
                            p1.size(), p1, p2.size(), p2);
                        (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                        (void)co_await st.close_output();
                    } else {
                        if (!req.contains("Cookie: webvpn=chunked-ok-tok")) co_return;
                        constexpr std::string_view ok_h =
                            "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.44\r\n"
                            "X-CSTP-MTU: 1380\r\nX-CSTP-DNS: 10.99.0.53\r\n\r\n";
                        if (!co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(ok_h.data()), ok_h.size()))) co_return;
                        auto hdr_end = req.find("\r\n\r\n") + 4;
                        std::vector<std::uint8_t> rx(req.begin() + static_cast<std::ptrdiff_t>(hdr_end), req.end());
                        MockL3Peer l3; std::vector<std::vector<std::uint8_t>> replies;
                        while (!stop) {
                            for (;;) {
                                auto d = openconnect::decode_cstp_frame(rx); if (!d) { if (d.error() == "incomplete") break; co_return; }
                                auto [fr, used] = std::move(*d); rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(used));
                                if (fr.type == openconnect::CstpType::data) {
                                    replies.clear();
                                    l3.on_ip(fr.payload, [&](std::span<std::uint8_t const> rp) {
                                        if (auto r = openconnect::encode_cstp_frame(openconnect::CstpType::data, rp)) replies.push_back(std::move(*r));
                                    });
                                    for (auto const& r : replies) if (!co_await st.send(r)) co_return;
                                }
                            }
                            auto r = co_await st.read(b); if (!r || *r == 0) break;
                            rx.insert(rx.end(), b.begin(), b.begin() + static_cast<std::ptrdiff_t>(*r));
                        }
                    }
                }
            }(acc, *scred, stop));
            std::jthread mthr([&] { mctx.run_for(8s); });

            constexpr std::string_view kTag = "oc-r2-chunked-default";
            clear_vpn_dns(VpnDnsKind::openconnect, kTag);
            config::OpenConnectEndpoint cfg{.l3 = {.interface_name = std::string(kTag), .mtu = 1380, .tag = std::string(kTag)},
                .host = "127.0.0.1", .port = port, .server_name = "localhost", .ca_file = pki.ca_crt.string(),
                .username = "alice", .group = "eng", .password_file = pw.string(), .dtls = false, .connect_timeout_ms = 3000};
            relay::Server srv, srv_b;
            auto idx = srv.add_openconnect(cfg);
            require(idx.has_value(), "R2 L-2 add oc");
            auto shared_ob = srv.share_outbounds();
            require(shared_ob.has_value() && srv.set_indexed_routes({}, *idx).has_value() &&
                    srv_b.use_shared_outbounds(*shared_ob).has_value() && srv_b.set_indexed_routes({}, *idx).has_value(),
                    "R2 L-2 / r2b2 M-3 share openconnect outbound");
            auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "R2 L-2 start s5");
            auto s5_b = srv_b.start(0, relay::Inbound::socks5, 1); require(s5_b.has_value(), "r2b2 M-3 start sibling s5_b");
            std::atomic<bool> rstop{false}, rstop_b{false};
            std::jthread rthr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });
            std::jthread rthr_b([&] { while (!rstop_b) srv_b.poll(5ms); srv_b.stop(); });
            require(socks5_echo_test(*s5, "r2-chunked"), "R2 L-2 chunked HTTP auth + CSTP echo");
            auto snap = lookup_vpn_dns(VpnDnsKind::openconnect, kTag);
            require(snap.has_value() && snap->search_domains.empty() && snap->is_default,
                    "r2b2 M-14 OpenConnect empty search_domains sets is_default=true");
            rstop = true; rthr.join();
            // r2b2 M-3: Stopping srv (ctx A) MUST NOT break live sibling srv_b (ctx B) sharing the same OpenConnect factory!
            require(socks5_echo_test(*s5_b, "r2b2-m3-oc-sibling"), "r2b2 M-3 OpenConnect sibling ctx unaffected by stop_context");
            rstop_b = true; rthr_b.join();
            require(!lookup_vpn_dns(VpnDnsKind::openconnect, kTag).has_value(), "r2b2 M-14 OC DNS cleared on sibling stop");
            stop = true; acc.close(); mctx.stop(); mthr.join();
        }

        // 2. R2 L-2 negative: unsupported Transfer-Encoding: gzip and conflicting TE + Content-Length rejected!
        for (std::string_view bad_hdrs : {
                std::string_view{"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n<config-auth><session-token>x</session-token></config-auth>"},
                std::string_view{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"}}) {
            io::io_context mctx; io::tcp_acceptor acc{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "R2 L-2 neg listen");
            auto const port = acc.local_endpoint().port();
            capy::run_async(mctx.get_executor())([](io::tcp_acceptor& acc, tls::ServerCredential const& scred, std::string resp) -> capy::task<> {
                auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
                auto hs = tls::make_server_handshake(scred, now_ms(), now_ms() + 2000); if (!hs) co_return;
                auto res = co_await tls::detail::server_handshake(sock, *hs); if (!res) co_return;
                tls::detail::ApplicationConnection<io::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
                tls::detail::ByteStream<io::tcp_socket> st(app);
                std::array<std::uint8_t, 2048> b{}; (void)co_await st.read(b);
                (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                (void)co_await st.close_output();
            }(acc, *scred, std::string(bad_hdrs)));
            std::jthread mthr([&] { mctx.run_for(3s); });
            run_vpn_relay_check([&](relay::Server& s) {
                return s.add_openconnect({.host = "127.0.0.1", .port = port, .server_name = "localhost",
                    .ca_file = pki.ca_crt.string(), .username = "alice", .password_file = pw.string(),
                    .dtls = false, .connect_timeout_ms = 1200});
            }, "oc-bad-te", false);
            acc.close(); mctx.stop(); mthr.join();
        }

        // 3. R2 M-11: Failed strict DTLS attempt with trailing garbage bytes on CONNECT does NOT poison retry!
        {
            io::io_context mctx; io::tcp_acceptor acc{mctx}; io::udp_socket udp_srv{mctx};
            require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "R2 M-11 listen");
            require(!udp_srv.open() && !udp_srv.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "R2 M-11 udp");
            auto const port = acc.local_endpoint().port(), dtls_port = udp_srv.local_endpoint().port();
            std::atomic<bool> stop{false}, bh{false}; std::atomic<int> drx{0};
            capy::run_async(mctx.get_executor())([](io::io_context& mctx, io::tcp_acceptor& acc, io::udp_socket& udp_srv,
                std::uint16_t dtls_port, tls::ServerCredential const& scred, std::atomic<bool>& stop,
                std::atomic<bool>& bh, std::atomic<int>& drx) -> capy::task<> {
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
                            "X-DTLS-Port: {}\r\n\r\n\xde\xad\xbe\xef", dtls_port);
                        (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                        while (!stop) { auto r = co_await st.read(b); if (!r || *r == 0) break; }
                    } else {
                        std::string resp = std::format(
                            "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.99.0.61\r\n"
                            "X-DTLS-Session-ID: 1122334455667788\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES128-GCM-SHA256\r\n"
                            "X-DTLS-Port: {}\r\n\r\n", dtls_port);
                        capy::run_async(mctx.get_executor())(oc_mtls_otp_tests::run_dtls12_udp_mock(udp_srv, *sec, stop, bh, drx));
                        (void)co_await st.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                        while (!stop) { auto r = co_await st.read(b); if (!r || *r == 0) break; }
                    }
                }
            }(mctx, acc, udp_srv, dtls_port, *scred, stop, bh, drx));
            std::jthread mthr([&] { mctx.run_for(6s); });

            fs::path ck = pki.ca_crt.parent_path() / "oc_retry_ck";
            write_secret_file(ck, "retry-cookie\n");
            relay::Server srv;
            auto idx = srv.add_openconnect({.host = "127.0.0.1", .port = port, .server_name = "localhost",
                .ca_file = pki.ca_crt.string(), .cookie_file = ck.string(),
                .dtls = true, .dtls_fallback = false, .connect_timeout_ms = 500});
            require(idx.has_value() && srv.set_indexed_routes({}, *idx).has_value(), "R2 M-11 add oc");
            auto s5 = srv.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "R2 M-11 start s5");
            std::atomic<bool> rstop{false};
            std::jthread rthr([&] { while (!rstop) srv.poll(5ms); srv.stop(); });
            require(!socks5_echo_test(*s5, "r2-m11-attempt1"), "R2 M-11 attempt 1 fails strict DTLS");
            require(socks5_echo_test(*s5, "r2-m11-attempt2"), "R2 M-11 retry succeeds without stale rx_buf bytes");
            rstop = true; rthr.join();
            stop = true; udp_srv.cancel(); acc.close(); mctx.stop(); mthr.join();
        }
    }
}
