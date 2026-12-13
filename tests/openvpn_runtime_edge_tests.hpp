#pragma once

namespace ovpn_r2_runtime_tests {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    inline auto test_ovpn_session_r2_lifecycle_and_rekey(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        using namespace relay::endpoints::ovpn_srv_detail;
        auto scfg = ovpn_srv_mtls_tests::make_server_cfg(
            pki, pw, config::OpenVpnTransport::udp, config::OpenVpnTlsAuthMode::none,
            {config::OpenVpnCipher::aes_256_gcm});
        scfg.verify_client_certificate = config::ClientCertVerify::none;
        auto loaded = load_server_shared_config(scfg, true);
        require(loaded.has_value(), "R2 H-1 load server config");
        auto& [shared, pool] = *loaded;

        auto cli_id = tls::ClientProfile::load("localhost", pki.ca_crt.string());
        require(cli_id.has_value(), "R2 H-1 load cli profile");
        auto drive_to_wait_push = [&](ServerClientSession& sess, openvpn::ControlChannel& cli_ctrl,
                                      std::optional<tls::ApplicationIo>& cli_app,
                                      std::vector<std::uint8_t>& cli_tls_rx,
                                      openvpn::KeyMaterial& cli_km, std::uint64_t t0) {
            auto send_to_srv = [&](std::vector<openvpn::ControlPacket> const& pkts, std::uint64_t ts) {
                for (auto const& p : pkts) {
                    auto w = openvpn::encode_control_packet(p);
                    require(w.has_value(), "R2 encode cli ctrl");
                    auto out = sess.on_wire_packet(*w, ts);
                    for (auto const& sw : out.tx_wire) {
                        auto scp = openvpn::decode_control_packet(sw);
                        if (!scp) continue;
                        auto ch = cli_ctrl.on_packet(*scp, ts, false);
                        if (ch && !ch->empty()) cli_tls_rx.insert(cli_tls_rx.end(), ch->begin(), ch->end());
                        if (auto ack = cli_ctrl.take_ack()) {
                            auto aw = openvpn::encode_control_packet(*ack);
                            if (aw) (void)sess.on_wire_packet(*aw, ts);
                        }
                    }
                }
            };
            send_to_srv({cli_ctrl.begin_client_reset(t0)}, t0);
            require(sess.phase() == ServerClientSession::Phase::tls_handshake && !sess.has_lease(),
                    "R2 H-1 reset enters tls_handshake without lease");

            // Wrong-phase SOFT_RESET_V1 during tls_handshake must NOT mutate epoch!
            auto bad_sr = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_soft_reset_v1, .key_id = 1,
                .session_id = cli_ctrl.local_session_id(), .remote_session_id = cli_ctrl.remote_session_id(),
                .packet_id = 0});
            require(bad_sr.has_value(), "R2 M-1 encode wrong-phase sr");
            (void)sess.on_wire_packet(*bad_sr, t0 + 1);
            require(sess.phase() == ServerClientSession::Phase::tls_handshake, "R2 M-1 wrong-phase sr ignored");

            auto wall_s = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = cli_id->handshake(t0, t0 + 5000, wall_s);
            require(hs.has_value(), "R2 H-1 cli hs");
            for (int iter = 0; iter < 32 && !hs->complete(); ++iter) {
                if (!hs->pending_output().empty()) {
                    auto out = hs->pending_output();
                    std::size_t const n = out.size();
                    auto pkts = cli_ctrl.enqueue_tls_bytes(out, t0 + 10);
                    require(!pkts.empty() && hs->written(n, t0 + 10), "R2 H-1 cli hs write");
                    send_to_srv(pkts, t0 + 10);
                }
                while (!cli_tls_rx.empty() && !hs->complete()) {
                    auto f = hs->feed(cli_tls_rx, t0 + 10);
                    require(f.has_value(), "R2 H-1 cli hs feed");
                    if (f->consumed == 0) break;
                    cli_tls_rx.erase(cli_tls_rx.begin(), cli_tls_rx.begin() + static_cast<std::ptrdiff_t>(f->consumed));
                }
            }
            require(hs->complete(), "R2 H-1 TLS complete");
            auto recs = hs->take_application_records();
            require(recs.has_value(), "R2 H-1 cli app recs");
            cli_app.emplace(std::move(*recs));

            openvpn::KeyMethod2Client kmc{};
            require(crypto::random_bytes(kmc.pre_master).has_value() &&
                    crypto::random_bytes(kmc.random1).has_value() &&
                    crypto::random_bytes(kmc.random2).has_value(), "R2 H-1 km2 rng");
            kmc.options = openvpn::build_options_string(openvpn::Transport::udp, openvpn::Cipher::aes_256_gcm, 1400, false, false);
            kmc.username = "alice"; kmc.password = "s3cr3t";
            kmc.peer_info = openvpn::build_client_peer_info(std::array{openvpn::Cipher::aes_256_gcm}, 1400, true);
            auto kmw = openvpn::encode_key_method2_client(kmc);
            require(kmw && cli_app->send(*kmw), "R2 H-1 send km2");
            while (!cli_app->pending_output().empty()) {
                auto out = cli_app->pending_output();
                std::size_t const n = out.size();
                auto pkts = cli_ctrl.enqueue_tls_bytes(out, t0 + 20);
                require(!pkts.empty() && cli_app->written(n), "R2 H-1 flush km2");
                send_to_srv(pkts, t0 + 20);
            }
            std::vector<std::uint8_t> srv_plain;
            while (!cli_tls_rx.empty()) {
                auto f = cli_app->feed(cli_tls_rx);
                require(f.has_value(), "R2 H-1 feed srv km2");
                cli_tls_rx.erase(cli_tls_rx.begin(), cli_tls_rx.begin() + static_cast<std::ptrdiff_t>(f->consumed));
                if (f->event && f->event->kind == tls::ApplicationEventKind::data)
                    srv_plain.insert(srv_plain.end(), f->event->data.begin(), f->event->data.end());
                if (!f->consumed) break;
            }
            auto kms = openvpn::decode_key_method2_server(srv_plain);
            require(kms.has_value(), "R2 H-1 decoded srv km2");
            auto km = openvpn::derive_key_method2_keys(
                kmc.pre_master, kmc.random1, kms->random1, kmc.random2, kms->random2,
                cli_ctrl.local_session_id(), cli_ctrl.remote_session_id(), false);
            require(km.has_value(), "R2 H-1 derive km2");
            cli_km = *km;
        };

        // 1. Session stops at wait_push_req: ZERO lease allocated, DATA_V2 rejected, 8s deadline closes it!
        {
            ServerClientSession sess(shared, pool, 0xaaaa111122223333ull, 1000);
            openvpn::ControlChannel cli_ctrl(0xbbbb111122223333ull, false);
            std::optional<tls::ApplicationIo> cli_app;
            std::vector<std::uint8_t> cli_tls_rx;
            openvpn::KeyMaterial cli_km{};
            drive_to_wait_push(sess, cli_ctrl, cli_app, cli_tls_rx, cli_km, 1000);
            require(sess.phase() == ServerClientSession::Phase::wait_push_req &&
                    !sess.has_lease() && pool.active_count() == 0 && !sess.established(),
                    "R2 H-1 wait_push_req holds ZERO lease and is NOT established");
            // Attempt early DATA_V2 delivery before PUSH_REQUEST -> MUST be rejected!
            openvpn::DataChannel cli_dc;
            require(cli_dc.init(openvpn::Cipher::aes_256_gcm, cli_km, 1, 0, 1020).has_value(), "R2 H-1 cli dc");
            std::array<std::uint8_t, 20> fake_ip{}; fake_ip[0] = 0x45; fake_ip[3] = 20;
            auto early_d2 = cli_dc.seal_data_v2(fake_ip);
            require(early_d2.has_value(), "R2 H-1 seal early data_v2");
            auto d2_out = sess.on_wire_packet(*early_d2, 1030);
            require(!d2_out.authenticated_rx && !d2_out.rx_ip.has_value() && !sess.established(),
                    "R2 H-1 DATA_V2 gated strictly on establishment");
            // Fixed 8s establishment deadline closes wait_push_req cleanly!
            auto expired = sess.tick(1000 + ServerClientSession::kPendingHandshakeTimeoutMs);
            require(expired.closed && sess.closed() && !sess.has_lease() && pool.active_count() == 0,
                    "R2 H-1 wait_push_req times out at 8s with zero lease leak");
        }

        // 2. Complete PUSH_REQUEST -> lease allocated, then verify rekey deadline enforcement on packet receipt!
        {
            ServerClientSession sess(shared, pool, 0xcccc111122223333ull, 2000);
            openvpn::ControlChannel cli_ctrl(0xdddd111122223333ull, false);
            std::optional<tls::ApplicationIo> cli_app;
            std::vector<std::uint8_t> cli_tls_rx;
            openvpn::KeyMaterial cli_km{};
            drive_to_wait_push(sess, cli_ctrl, cli_app, cli_tls_rx, cli_km, 2000);
            constexpr std::array<std::uint8_t, 13> kPushReq{'P','U','S','H','_','R','E','Q','U','E','S','T','\0'};
            require(cli_app->send(kPushReq).has_value(), "R2 H-1 send push_req");
            SessionOutcome est_out{};
            while (!cli_app->pending_output().empty()) {
                auto out = cli_app->pending_output(); std::size_t const n = out.size();
                auto pkts = cli_ctrl.enqueue_tls_bytes(out, 2030);
                require(!pkts.empty() && cli_app->written(n), "R2 H-1 flush push_req");
                for (auto const& p : pkts) {
                    auto w = openvpn::encode_control_packet(p);
                    est_out = sess.on_wire_packet(*w, 2030);
                }
            }
            require(est_out.just_established && sess.established() && sess.has_lease() && pool.active_count() == 1,
                    "R2 H-1 PUSH_REQUEST allocates lease and establishes session");

            // R2 M-1: initiate soft-reset at t=3000 -> deadline=18000; second peer soft-reset at t=3500 must NOT reset deadline;
            // packet arriving at t=18000 (BEFORE tick!) must abort expired rekey immediately!
            auto sr_out = sess.initiate_soft_reset(3000);
            require(!sr_out.tx_wire.empty() && sess.phase() == ServerClientSession::Phase::reneg_tls, "R2 M-1 start rekey");
            auto second_sr = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_soft_reset_v1, .key_id = 2,
                .session_id = cli_ctrl.local_session_id(), .remote_session_id = cli_ctrl.remote_session_id(),
                .packet_id = 0});
            require(second_sr.has_value(), "R2 M-1 second sr");
            (void)sess.on_wire_packet(*second_sr, 3500);
            require(sess.phase() == ServerClientSession::Phase::reneg_tls, "R2 M-1 second sr ignored during active rekey");
            auto late_pkt = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_v1, .key_id = 1,
                .session_id = cli_ctrl.local_session_id(), .remote_session_id = cli_ctrl.remote_session_id(),
                .packet_id = 1, .payload = {0x16, 0x03, 0x01, 0x00, 0x01, 0x00}});
            require(late_pkt.has_value(), "R2 M-1 encode late rekey pkt");
            (void)sess.on_wire_packet(*late_pkt, 3000 + ServerClientSession::kRekeyTimeoutMs);
            require(sess.phase() == ServerClientSession::Phase::established,
                    "R2 M-1 expired rekey aborted on packet receipt even before tick()");
            if (auto lease = sess.take_lease()) pool.release(*lease);
        }
    }

    inline auto test_ovpn_server_r2_tcp_drain_roam_and_default_dns(
        ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& pw) -> void {
        using namespace relay::endpoints;
        // 1. R2 M-4b: OpenVPN TCP server drains terminal AUTH_FAILED / TLS alert before closing!
        {
            io::io_context srv_ctx;
            auto scfg = ovpn_srv_mtls_tests::make_server_cfg(
                pki, pw, config::OpenVpnTransport::tcp, config::OpenVpnTlsAuthMode::none,
                {config::OpenVpnCipher::aes_256_gcm});
            scfg.verify_client_certificate = config::ClientCertVerify::require;
            auto host_res = OpenVpnServerHost::create(srv_ctx, scfg, {});
            require(host_res.has_value(), "R2 M-4b create tcp server");
            auto host = *host_res;
            auto port = host->start(); require(port.has_value(), "R2 M-4b start tcp server");
            std::jthread srv_thr([&] { srv_ctx.run_for(5s); });

            // Connect raw TCP client without client cert and read until TLS fatal alert arrives!
            Fd fd(::socket(AF_INET, SOCK_STREAM, 0));
            timeval tv{2, 0};
            (void)::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            sockaddr_in sa{.sin_family = AF_INET, .sin_port = htons(*port), .sin_addr = {htonl(INADDR_LOOPBACK)}};
            auto connect_eintr = [&]() {
                if (fd.fd < 0) return false;
                if (::connect(fd.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) return true;
                if (errno != EINTR) return false;
                pollfd pfd{fd.fd, POLLOUT, 0}; int so_err = 0; socklen_t slen = sizeof(so_err);
                while (::poll(&pfd, 1, 2000) < 0 && errno == EINTR) {}
                return ::getsockopt(fd.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0;
            };
            require(connect_eintr(), "R2 M-4b connect");
            openvpn::ControlChannel cc(0x13572468ull, false);
            auto send_tcp = [&](openvpn::ControlPacket const& cp) {
                auto w = openvpn::encode_control_packet(cp);
                auto f = openvpn::encode_tcp_frame(*w);
                require(f && xfer_fd(fd.fd, f->data(), f->size(), true), "R2 M-4b send tcp frame");
            };
            std::vector<std::uint8_t> rx;
            auto recv_tcp = [&]() -> std::optional<std::vector<std::uint8_t>> {
                std::array<std::uint8_t, 4096> b{};
                for (;;) {
                    auto d = openvpn::decode_tcp_frame(rx);
                    if (!d) return std::nullopt;
                    if (*d) { auto p = std::move((*d)->first); rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>((*d)->second)); return p; }
                    ssize_t n = -1;
                    do { n = ::recv(fd.fd, b.data(), b.size(), 0); } while (n < 0 && errno == EINTR);
                    if (n <= 0) return std::nullopt;
                    rx.insert(rx.end(), b.begin(), b.begin() + n);
                }
            };
            send_tcp(cc.begin_client_reset(now_ms()));
            auto p0 = recv_tcp(); require(p0.has_value(), "R2 M-4b srv reset");
            auto cp0 = openvpn::decode_control_packet(*p0);
            require(cp0 && cc.on_packet(*cp0, now_ms(), false).has_value(), "R2 M-4b accept reset");
            if (auto ack = cc.take_ack()) send_tcp(*ack);

            auto cid = tls::ClientProfile::load("localhost", pki.ca_crt.string());
            require(cid.has_value(), "R2 M-4b cli profile");
            auto wall_s = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = cid->handshake(now_ms(), now_ms() + 3000, wall_s);
            require(hs.has_value(), "R2 M-4b cli hs");
            std::vector<std::uint8_t> tls_rx;
            while (!hs->complete()) {
                if (!hs->pending_output().empty()) {
                    auto out = hs->pending_output(); std::size_t const n = out.size();
                    for (auto const& c : cc.enqueue_tls_bytes(out, now_ms())) send_tcp(c);
                    require(hs->written(n, now_ms()).has_value(), "R2 M-4b written");
                    if (hs->complete()) break;
                }
                if (auto p = recv_tcp()) {
                    auto cp = openvpn::decode_control_packet(*p);
                    if (cp) {
                        auto ch = cc.on_packet(*cp, now_ms(), false);
                        if (auto ack = cc.take_ack()) send_tcp(*ack);
                        if (ch && !ch->empty()) tls_rx.insert(tls_rx.end(), ch->begin(), ch->end());
                    }
                } else break;
                while (!tls_rx.empty() && !hs->complete()) {
                    auto f = hs->feed(tls_rx, now_ms());
                    if (!f || f->consumed == 0) break;
                    tls_rx.erase(tls_rx.begin(), tls_rx.begin() + static_cast<std::ptrdiff_t>(f->consumed));
                }
            }
            require(hs->complete(), "R2 M-4b client finished without cert");
            auto recs = hs->take_application_records(); require(recs.has_value(), "R2 M-4b app recs");
            tls::ApplicationIo app(std::move(*recs));
            bool got_fatal_alert = false;
            for (int tries = 0; tries < 8 && !got_fatal_alert; ++tries) {
                while (!tls_rx.empty()) {
                    auto f = app.feed(tls_rx);
                    if (!f) break;
                    tls_rx.erase(tls_rx.begin(), tls_rx.begin() + static_cast<std::ptrdiff_t>(f->consumed));
                    if (f->event && f->event->kind == tls::ApplicationEventKind::fatal_alert) { got_fatal_alert = true; break; }
                    if (!f->consumed) break;
                }
                if (got_fatal_alert) break;
                auto p = recv_tcp();
                if (!p) break;
                auto cp = openvpn::decode_control_packet(*p);
                if (cp) {
                    auto ch = cc.on_packet(*cp, now_ms(), false);
                    if (ch && !ch->empty()) tls_rx.insert(tls_rx.end(), ch->begin(), ch->end());
                }
            }
            require(got_fatal_alert, "R2 M-4b TCP server drained encrypted TLS fatal alert before closing");
            host->stop(); // Off-executor stop!
            auto qdl = std::chrono::steady_clock::now() + 2s;
            while (!host->quiesced() && std::chrono::steady_clock::now() < qdl) std::this_thread::yield();
            require(host->quiesced(), "R2 H-2 off-executor stop quiesced cleanly");
            srv_ctx.stop(); srv_thr.join();
        }

        // 2. R2 H-2 + M-3 (UDP roaming collision) + r2b2 M-14 (empty search_domains -> is_default=true)!
        {
            io::io_context srv_ctx;
            MockL3Peer l3;
            std::weak_ptr<OpenVpnServerHost> weak_host;
            std::atomic<std::uint32_t> pid_a{0};
            OpenVpnServerCallbacks cbs{};
            cbs.on_client_connected = [&](std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
                pid_a.store(pid, std::memory_order_release);
            };
            cbs.on_client_ip = [&](std::uint32_t pid, std::span<std::uint8_t const> pkt) {
                if (auto h = weak_host.lock())
                    l3.on_ip(pkt, [&](std::span<std::uint8_t const> rp) { (void)h->send_ip_to_peer(pid, rp); });
            };
            auto scfg = ovpn_srv_mtls_tests::make_server_cfg(
                pki, pw, config::OpenVpnTransport::udp, config::OpenVpnTlsAuthMode::none,
                {config::OpenVpnCipher::aes_256_gcm});
            scfg.push.search_domains.clear(); // r2b2 M-14: empty search domains -> is_default == true!
            auto host_res = OpenVpnServerHost::create(srv_ctx, scfg, std::move(cbs));
            require(host_res.has_value(), "R2 M-3 create udp server");
            auto host = *host_res; weak_host = host;
            auto port = host->start(); require(port.has_value(), "R2 M-3 start udp server");
            std::jthread srv_thr([&] { srv_ctx.run_for(8s); });

            constexpr std::string_view kTag = "ovpn-r2-default-dns";
            clear_vpn_dns(VpnDnsKind::openvpn, kTag);
            config::OpenVpnClientEndpoint ccfg{};
            ccfg.l3 = {.interface_name = std::string(kTag), .mtu = 1400, .tag = std::string(kTag)};
            ccfg.transport = config::OpenVpnTransport::udp;
            ccfg.host = "127.0.0.1"; ccfg.port = *port; ccfg.server_name = "localhost";
            ccfg.ca_file = pki.ca_crt.string(); ccfg.certificate_sha256 = {pki.srv_sha256};
            ccfg.client_cert_file = pki.cli_crt.string(); ccfg.client_key_file = pki.cli_key.string();
            ccfg.username = "alice"; ccfg.password_file = pw.string();
            ccfg.explicit_exit_notify = 2; ccfg.connect_timeout_ms = 3000;

            relay::Server rs, rs_b;
            auto idx = rs.add_openvpn(ccfg);
            require(idx.has_value(), "R2 M-3 add client");
            auto shared_ob = rs.share_outbounds();
            require(shared_ob.has_value() && rs.set_indexed_routes({}, *idx).has_value() &&
                    rs_b.use_shared_outbounds(*shared_ob).has_value() && rs_b.set_indexed_routes({}, *idx).has_value(),
                    "R2 M-3 / r2b2 M-3 share openvpn outbound");
            auto s5 = rs.start(0, relay::Inbound::socks5, 1); require(s5.has_value(), "R2 M-3 start s5");
            auto s5_b = rs_b.start(0, relay::Inbound::socks5, 1); require(s5_b.has_value(), "r2b2 M-3 start sibling s5_b");
            std::atomic<bool> rstop{false}, rstop_b{false};
            std::jthread rthr([&] { while (!rstop) rs.poll(5ms); rs.stop(); });
            std::jthread rthr_b([&] { while (!rstop_b) rs_b.poll(5ms); rs_b.stop(); });
            require(socks5_echo_test(*s5, "r2-default-dns-1"), "R2 M-3 client A echo");

            auto snap = lookup_vpn_dns(VpnDnsKind::openvpn, kTag);
            require(snap.has_value() && snap->search_domains.empty() && snap->is_default,
                    "r2b2 M-14 OpenVPN empty search_domains sets is_default=true");

            // Peer B starts a pending handshake from its own UDP port; then spoofed DATA_V2 for peer A from B's port
            // MUST NOT clobber B's control mapping!
            Fd sock_b(::socket(AF_INET, SOCK_DGRAM, 0));
            timeval tv{1, 0}; (void)::setsockopt(sock_b.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            sockaddr_in dst{.sin_family = AF_INET, .sin_port = htons(*port), .sin_addr = {htonl(INADDR_LOOPBACK)}};
            auto rst_b = openvpn::encode_control_packet({
                .opcode = openvpn::Opcode::control_hard_reset_client_v2, .session_id = 0x5544332211009988ull, .packet_id = 0});
            require(sock_b.fd >= 0 && rst_b.has_value(), "R2 M-3 peer B reset");
            ssize_t sb_tx = -1;
            do { sb_tx = ::sendto(sock_b.fd, rst_b->data(), rst_b->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)); } while (sb_tx < 0 && errno == EINTR);
            require(sb_tx > 0, "R2 M-3 peer B send reset");
            std::array<std::uint8_t, 512> rbuf{};
            ssize_t rb_n = -1;
            do { rb_n = ::recv(sock_b.fd, rbuf.data(), rbuf.size(), 0); } while (rb_n < 0 && errno == EINTR);
            require(rb_n > 0, "R2 M-3 peer B received server reset");
            auto const pa = pid_a.load(std::memory_order_acquire);
            std::vector<std::uint8_t> collide_d2(40, 0xaa);
            collide_d2[0] = static_cast<std::uint8_t>(static_cast<std::uint8_t>(openvpn::Opcode::data_v2) << 3);
            collide_d2[1] = static_cast<std::uint8_t>((pa >> 16) & 0xffu);
            collide_d2[2] = static_cast<std::uint8_t>((pa >> 8) & 0xffu);
            collide_d2[3] = static_cast<std::uint8_t>(pa & 0xffu);
            (void)::sendto(sock_b.fd, collide_d2.data(), collide_d2.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            require(socks5_echo_test(*s5, "r2-after-collide"), "R2 M-3 client A still works after collision attempt");

            // Off-executor public API calls: send_ip_to_peer, trigger_rekey, stop!
            std::array<std::uint8_t, 20> dummy_ip{}; dummy_ip[0] = 0x45; dummy_ip[3] = 20;
            require(host->send_ip_to_peer(pa, dummy_ip), "R2 H-2 off-executor send_ip_to_peer");
            require(host->trigger_rekey(pa), "R2 H-2 off-executor trigger_rekey");
            rstop = true; rthr.join();
            // r2b2 M-3: Stopping rs (ctx A) MUST NOT break live sibling rs_b (ctx B) sharing the same OpenVPN factory!
            require(socks5_echo_test(*s5_b, "r2b2-m3-ovpn-sibling"), "r2b2 M-3 OpenVPN sibling ctx unaffected by stop_context");
            rstop_b = true; rthr_b.join();
            require(!lookup_vpn_dns(VpnDnsKind::openvpn, kTag).has_value(), "R2 M-14 default DNS cleared on stop");
            host->stop();
            auto qdl = std::chrono::steady_clock::now() + 2s;
            while (!host->quiesced() && std::chrono::steady_clock::now() < qdl) std::this_thread::yield();
            require(host->quiesced(), "R2 H-2 UDP host off-executor stop quiesced");
            srv_ctx.stop(); srv_thr.join();
        }
    }

    inline auto run_all(ovpn_srv_mtls_tests::TestPki const& pki, fs::path const& tmp, fs::path const& pw) -> void {
        test_ovpn_session_r2_lifecycle_and_rekey(pki, pw);
        test_ovpn_server_r2_tcp_drain_roam_and_default_dns(pki, pw);
        ovpn_r2_oc_runtime_tests::test_openconnect_r2_chunked_retry_and_per_ctx(pki, pw);
        ovpn_r3_runtime_tests::run_all(pki, tmp, pw);
    }
}
