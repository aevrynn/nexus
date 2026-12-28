// Regression tests for Wave 3 Core audit findings:
// - TUIC pre-auth DoS caps (window, byte/stream limits, unauth conn cap, auth_timeout)
// - Linux 4-worker TUIC SO_ATTACH_REUSEPORT_CBPF CID steering across NAT source-port migration
// - Multi-worker TUIC & Hysteria2 TrafficRegistry visibility and close-by-ID
// - Non-throwing compact_reload_identity_equals & KDL Unicode-escaped proxy-providers guard
#if !defined(_WIN32)
#include "support/quic_audit_fixtures.hpp"
#endif

import std;
import capy;
import corosio;
import crypto;
import cli.proxy_log;
import cli.proxy_providers;
import hysteria2.client;
import hysteria2.client_profile;
import hysteria2.credential;
import net.datagram_driver;
import ngtcp2;
import platform.socket_options;
import quic.cid_registry;
import quic.connection;
import quic.datagram_port;
import quic.datagram_session;
import quic.transport_memory;
import relay;
import relay.hysteria2_host;
import relay.tuic_host;
import tls.fingerprint;
import tls.server_credential;
import tuic.application;
import tuic.client;
import tuic.server;
import tuic.transport_options;
import tuic.wire;

namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    void require(bool cond, std::string_view msg) { if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); } }
    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> { return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()}; }
    auto payload_sv(std::span<std::uint8_t const> b) noexcept -> std::string_view { return {reinterpret_cast<char const*>(b.data()), b.size()}; }

    struct Fixture {
        std::filesystem::path dir;
        std::string cert_file, key_file, uuid_file, pass_file;
        Fixture() {
            dir = std::filesystem::temp_directory_path() / ("nexus-quic-audit-" + std::to_string(Clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(dir);
            cert_file = (dir / "cert.pem").string(); key_file = (dir / "key.pem").string();
            uuid_file = (dir / "uuid.txt").string(); pass_file = (dir / "pass.txt").string();
            auto cmd = std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
                "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
                key_file, cert_file);
            require(std::system(cmd.c_str()) == 0, "openssl cert gen");
            std::ofstream(uuid_file) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
            std::ofstream(pass_file) << "audit-secret-pass\n";
            auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
            for (auto const& f : {key_file, uuid_file, pass_file})
                std::filesystem::permissions(f, priv, std::filesystem::perm_options::replace);
        }
        ~Fixture() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        auto credential() const -> tls::ServerCredential {
            auto rd = [](std::string const& p) { std::ifstream f(p, std::ios::binary); return std::string(std::istreambuf_iterator<char>(f), {}); };
            auto c = rd(cert_file), k = rd(key_file);
            auto cred = tls::ServerCredential::create_file_contents(as_u8(c), as_u8(k));
            require(cred.has_value(), "server credential"); return std::move(*cred);
        }
    };

#if !defined(_WIN32)
    using quic_audit_fixtures::open_nb_sock;
    using quic_audit_fixtures::UdpEcho;
    using quic_audit_fixtures::TcpServer;
#if defined(__linux__)
    using quic_audit_fixtures::NatRebindProxy;
#endif

    // Minimal unauthenticated QUIC peer (completes TLS handshake with ALPN "h3" without TUIC Authenticate).
    struct RawQuicApp {
        using Transport = quic::Connection<tuic::ClientProfile::Tls, RawQuicApp>;
        tuic::ClientProfile::Tls& tls; capy::async_event& ev; quic::CidRegistry<1, 8>& reg; quic::SessionHandle owner;
        Transport* transport = nullptr;
        bool handshake = false, stopping_ = false, flood_bytes = false, flood_sent = false, reset_undelivered = false, reset_sent = false;
        std::uint64_t r_max_data = 0, r_bidi = 0, r_uni = 0, r_bidi_win = 0, r_uni_win = 0, now_ns = 0;
        std::int64_t flood_sid = -1; std::vector<std::uint8_t> flood_buf; std::size_t flood_off = 0;

        auto attach(Transport& t) noexcept -> void { transport = &t; }
        auto time(std::uint64_t t) noexcept -> void { now_ns = t; }
        auto request_stop() noexcept -> void { stopping_ = true; ev.set(); }
        auto stopping() const noexcept -> bool { return stopping_; }
        auto joined() noexcept -> void {} auto drain() noexcept -> void {}
        auto add_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int { return reg.insert(owner, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure; }
        auto remove_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id) noexcept -> int { (void)reg.remove(owner, {id.data, id.datalen}); return 0; }
        auto handshake_confirmed(Transport&) noexcept -> int { return 0; }
        auto handshake_complete(Transport& t) -> int {
            handshake = true;
            if (auto const* p = ngtcp2::ngtcp2_conn_get_remote_transport_params2(t.native())) {
                r_max_data = p->initial_max_data; r_bidi = p->initial_max_streams_bidi; r_uni = p->initial_max_streams_uni;
                r_bidi_win = p->initial_max_stream_data_bidi_remote; r_uni_win = p->initial_max_stream_data_uni;
            }
            if (flood_bytes) {
                (void)ngtcp2::ngtcp2_conn_open_bidi_stream(t.native(), &flood_sid, nullptr);
                flood_buf = {0x05, 0x01, 0x01, 0x00, 0x50, 127, 0, 0, 1}; flood_buf.resize(17 * 1024, 0x41);
            } else if (reset_undelivered) {
                (void)ngtcp2::ngtcp2_conn_open_uni_stream(t.native(), &flood_sid, nullptr);
            }
            ev.set(); return 0;
        }
        auto stream_data(Transport&, std::uint32_t, std::int64_t, std::uint64_t, std::span<std::uint8_t const>, void*) -> int { return 0; }
        auto stream_acked(Transport&, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stream_close(Transport&, std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stream_reset(Transport&, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stop_sending(Transport&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto stream_limit(Transport&, std::int64_t, std::uint64_t, void*) -> int { ev.set(); return 0; }
        auto stream_limit(Transport&, bool, std::uint64_t) -> int { ev.set(); return 0; }
        auto datagram(Transport&, std::span<std::uint8_t const>) -> int { return 0; }
        auto connection_closed(Transport&, int) noexcept -> void { tls.cancel(); stopping_ = true; ev.set(); }
        auto output(std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path = nullptr) -> std::expected<std::size_t, int> {
            now_ns = now;
            if (handshake && reset_undelivered && !reset_sent && flood_sid >= 0) {
                std::array<std::uint8_t, 1200> drop{}; std::array<std::uint8_t, 900> dummy{};
                ngtcp2::ngtcp2_vec v{dummy.data(), dummy.size()};
                (void)transport->write_stream(drop, path, nullptr, flood_sid, std::span(&v, 1), false, now);
                (void)ngtcp2::ngtcp2_conn_shutdown_stream_write(transport->native(), 0, flood_sid, 0);
                reset_sent = true;
            }
            if (handshake && flood_bytes && flood_sid >= 0 && flood_off < flood_buf.size()) {
                ngtcp2::ngtcp2_vec v{flood_buf.data() + flood_off, flood_buf.size() - flood_off};
                auto w = transport->write_stream(out, path, nullptr, flood_sid, std::span(&v, 1), false, now);
                if (w && w->stream_bytes > 0) flood_off += static_cast<std::size_t>(w->stream_bytes);
                if (w && w->packet_bytes) { flood_sent = true; return w->packet_bytes; }
            }
            if (handshake && flood_bytes && flood_sent) {
                std::array<std::uint8_t, 1200> dg{}; dg[0] = 0x05; dg[1] = 0x02; ngtcp2::ngtcp2_vec v{dg.data(), dg.size()};
                if (auto r = transport->write_datagram(out, path, nullptr, 0, std::span(&v, 1), now); r && r->packet_bytes) return r->packet_bytes;
            }
            return transport->write_packet(out, path, nullptr, now);
        }
    };

    struct RawPeer {
        struct Fac {
            using Session = quic::DatagramSession<tuic::ClientProfile::Tls, RawQuicApp>;
            auto admit(ngtcp2::ngtcp2_pkt_hd const&, io::endpoint const&, Clock::time_point) const noexcept -> bool { return false; }
            auto create(quic::SessionHandle, quic::CidRegistry<1, 8>&, std::span<std::uint8_t const>, ngtcp2::ngtcp2_pkt_hd const&, io::endpoint const&, Clock::time_point) noexcept -> std::expected<Session*, int> { return std::unexpected(ngtcp2::err_callback_failure); }
            auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return true; }
            auto failed(quic::SessionHandle, int) noexcept -> void {} auto destroy(quic::SessionHandle, Session&) noexcept -> void {}
        };
        io::udp_socket sock; Fac fac; quic::DatagramPort<Fac, 1, 8, 8, false> port{fac};
        net::DatagramDriver<decltype(port), io::udp_socket> drv{sock, port};
        std::unique_ptr<tuic::ClientProfile::Tls> tls; quic::NativeTransportMemory<> mem{4 * 1024 * 1024};
        std::unique_ptr<RawQuicApp> app; std::unique_ptr<quic::DatagramSession<tuic::ClientProfile::Tls, RawQuicApp>> sess;
        io::endpoint local;
        explicit RawPeer(io::io_context& ctx) : sock(ctx) {}
        auto start(tuic::ClientProfile const& prof, io::endpoint peer, bool flood, bool reset_undeliv = false) -> void {
            require(!sock.open(io::family::v4) && !sock.bind({io::ipv4_address::loopback(), 0}), "raw peer bind");
            local = sock.local_endpoint(); auto slot = port.registry().reserve(); require(slot.has_value(), "raw peer slot");
            std::array<std::uint8_t, 8> sc{}; std::array<std::uint8_t, 16> dc{};
            require(crypto::random_bytes(sc) && crypto::random_bytes(dc) && port.registry().insert(*slot, sc).has_value(), "raw peer cid");
            auto t = prof.tls_client(peer); require(t.has_value(), "raw peer tls");
            tls = std::move(*t); app = std::make_unique<RawQuicApp>(RawQuicApp{*tls, drv.changed(), port.registry(), *slot});
            app->flood_bytes = flood; app->reset_undelivered = reset_undeliv;
            sess = std::make_unique<quic::DatagramSession<tuic::ClientProfile::Tls, RawQuicApp>>(*tls, *app, local);
            ngtcp2::ngtcp2_settings st{}; ngtcp2::ngtcp2_transport_params pm{}; tuic::apply_tuic_quic_config({}, 64, 65536, st, pm, false);
            ngtcp2::ngtcp2_cid s_cid{}, d_cid{}; ngtcp2::ngtcp2_cid_init(&s_cid, sc.data(), sc.size()); ngtcp2::ngtcp2_cid_init(&d_cid, dc.data(), dc.size());
            require(sess->start(false, d_cid, s_cid, peer, st, pm, mem.transport(), Clock::now()) == 0 && port.attach(*slot, *sess), "raw peer start");
            drv.notify();
        }
        auto stop() -> void { drv.finish(); }
    };

    auto run_tuic_pair(tuic::Client<>& client, capy::task<capy::results<>> ops) -> capy::task<> { (void)co_await capy::when_all(client.run(), std::move(ops)); }

    auto test_tuic_preauth_hardening(Fixture const& fx, TcpServer& tcp_echo) -> void {
        struct NullHooks {
            auto authenticated(quic::SessionHandle, std::size_t) noexcept -> void {}
            auto connect_stream(quic::SessionHandle, tuic::StreamHandle, tuic::TargetAddress const&) noexcept -> void {}
            auto udp_packet(quic::SessionHandle, tuic::IncomingUdpPacket) noexcept -> void {}
            auto udp_dissociate(quic::SessionHandle, std::uint16_t) noexcept -> void {}
            auto transport_closed(quic::SessionHandle) noexcept -> void {}
            auto session_drained(quic::SessionHandle) const noexcept -> bool { return true; }
            auto session_destroyed(quic::SessionHandle) noexcept -> void {}
        };
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        std::vector<tuic::UserCredential> users{{*uuid, "audit-secret-pass", "u1"}};
        auto cred = fx.credential();
        auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false, tuic::ClientTransportOptions{}, tls::Fingerprint::chrome);
        require(prof.has_value(), "preauth prof");

        io::io_context ctx; NullHooks hooks;
        tuic::ClientTransportOptions opts{}; opts.auth_timeout = std::chrono::milliseconds(400);
        tuic::Listener<NullHooks, 16, 64, 262144> listener(ctx, cred, users, opts, hooks);
        auto ep = listener.prepare({io::ipv4_address::loopback(), 0}, false); require(ep.has_value(), "preauth prepare");
        listener.start();

        RawPeer flooder(ctx); flooder.start(**prof, *ep, true);
        RawPeer resetter(ctx); resetter.start(**prof, *ep, false, true);
        std::array<std::unique_ptr<RawPeer>, 6> idlers;
        std::size_t max_unauth_seen = 0;
        bool verified_params = false, flood_evicted = false, reset_evicted = false, cap_checked = false, deadline_evicted = false;
        auto driver = [&]() -> capy::task<capy::results<>> {
            auto run_one = [](RawPeer* rp) -> capy::task<> { (void)co_await rp->drv.run(); };
            auto const flood_t0 = Clock::now();
            capy::run_async(ctx.get_executor())(run_one(&flooder));
            for (auto dl = flood_t0 + std::chrono::milliseconds(250); Clock::now() < dl && !(flooder.app->handshake && flooder.app->flood_sent && listener.sessions() == 0); ) {
                (void)co_await io::delay(std::chrono::milliseconds(5)); listener.maintain();
            }
            verified_params = flooder.app->handshake &&
                flooder.app->r_max_data == tuic::kTuicPreAuthMaxData && flooder.app->r_bidi == tuic::kTuicPreAuthMaxStreamsBidi &&
                flooder.app->r_uni == tuic::kTuicPreAuthMaxStreamsUni && flooder.app->r_bidi_win == tuic::kTuicPreAuthMaxStreamDataBidi &&
                flooder.app->r_uni_win == tuic::kTuicPreAuthMaxStreamDataUni;
            flood_evicted = flooder.app->flood_sent && listener.sessions() == 0 && (Clock::now() - flood_t0) < opts.auth_timeout;
            flooder.stop();
            // F3-M2: pre-auth RESET_STREAM with undelivered bytes (final_size > delivered) must fail auth immediately.
            auto const reset_t0 = Clock::now();
            capy::run_async(ctx.get_executor())(run_one(&resetter));
            for (auto dl = reset_t0 + std::chrono::milliseconds(250); Clock::now() < dl && !(resetter.app->reset_sent && listener.sessions() == 0); ) {
                (void)co_await io::delay(std::chrono::milliseconds(5)); listener.maintain();
            }
            reset_evicted = resetter.app->reset_sent && listener.sessions() == 0 && (Clock::now() - reset_t0) < opts.auth_timeout;
            resetter.stop();
            for (int i = 0; i < 10; ++i) { (void)co_await io::delay(std::chrono::milliseconds(5)); listener.maintain(); }
            for (auto& p : idlers) { p = std::make_unique<RawPeer>(ctx); p->start(**prof, *ep, false); capy::run_async(ctx.get_executor())(run_one(p.get())); }
            for (int i = 0; i < 12; ++i) { (void)co_await io::delay(std::chrono::milliseconds(15)); listener.maintain(); max_unauth_seen = std::max(max_unauth_seen, listener.unauthenticated_sessions()); }
            cap_checked = max_unauth_seen > 0 && max_unauth_seen <= 4;
            for (int i = 0; i < 60 && listener.sessions() > 0; ++i) { (void)co_await io::delay(std::chrono::milliseconds(20)); listener.maintain(); }
            deadline_evicted = listener.sessions() == 0 && listener.unauthenticated_sessions() == 0;
            for (auto& p : idlers) p->stop();
            listener.stop(); co_return capy::results<>{};
        };
        auto run_srv = [](auto& l, capy::task<capy::results<>> d) -> capy::task<> { (void)co_await capy::when_all(l.run(), std::move(d)); };
        capy::run_async(ctx.get_executor())(run_srv(listener, driver()));
        ctx.run();
        require(verified_params && flood_evicted && reset_evicted && cap_checked && deadline_evicted, "TUIC pre-auth hardening checks failed");

        // Post-auth full capacity (64 KiB stream > 16 KiB pre-auth cap, then 8 concurrent bidi streams > 4 cap)
        relay::Server parent; relay::TuicHost host(parent, cred, users, opts);
        auto bound = host.start({io::ipv4_address::loopback(), 0}, 1); require(bound.has_value(), "post-auth tuic start");
        io::io_context cctx; tuic::Client<> client(cctx, **prof);
        require(client.start({io::ipv4_address::loopback(), *bound}).has_value(), "post-auth client start");
        bool post_auth_ok = false;
        auto ops = [&]() -> capy::task<capy::results<>> {
            struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
            require(co_await client.ready(Clock::now() + std::chrono::seconds(8)), "post-auth ready");
            tuic::TargetAddress dst{tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, tcp_echo.port};
            auto ch0 = client.open_channel(dst); require(ch0.has_value(), "post-auth stream 0");
            std::string big(65536, 'Z');
            require(co_await (*ch0)->send(as_u8(big)) && co_await (*ch0)->close_output(), "post-auth 64K send");
            std::string rx; std::array<std::uint8_t, 4096> b{};
            for (;;) { auto n = co_await (*ch0)->read(b); require(n.has_value(), "post-auth 64K read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
            require(rx == big, "post-auth 64K echo exact");
            // After auth + 1 RTT, server MAX_STREAMS_BIDI expansion allows >= 8 concurrent bidi streams.
            std::vector<std::unique_ptr<tuic::Client<>::Channel>> chs;
            for (int i = 0; i < 8; ++i) { auto ch = client.open_channel(dst); require(ch.has_value(), "post-auth >4 bidi"); chs.push_back(std::move(*ch)); }
            for (std::size_t i = 0; i < chs.size(); ++i) {
                std::string m = "s-" + std::to_string(i);
                require(co_await chs[i]->send(as_u8(m)) && co_await chs[i]->close_output(), "post-auth stream send");
                auto n = co_await chs[i]->read(b); require(n && *n == m.size(), "post-auth stream echo");
            }
            post_auth_ok = true; co_return capy::results<>{};
        };
        capy::run_async(cctx.get_executor())(run_tuic_pair(client, ops()));
        cctx.run(); host.stop();
        require(post_auth_ok && host.healthy(), "post-auth full stream & window expansion passed");
        std::println("  [tuic-preauth] params + flood eviction + unauth cap + auth_timeout + post-auth 64K/8-streams PASSED");
    }

#if defined(__linux__)
    auto test_tuic_nat_migration_and_bpf(Fixture const& fx, UdpEcho& udp_echo, TcpServer& tcp_echo) -> void {
        require(platform::attach_quic_reuseport_cid_bpf(-1, 4) == std::errc::invalid_argument, "bpf invalid fd");
        // Verify Linux loopback (SKF_AD_RXHASH==0) spreads Long-Header Initials via DCID[0] at offset 6 & short headers at offset 1.
        {
            std::array<int, 4> fds{-1, -1, -1, -1}; int cli = open_nb_sock(SOCK_DGRAM); std::uint16_t port = 0;
            for (std::size_t i = 0; i < 4; ++i) {
                fds[i] = open_nb_sock(SOCK_DGRAM); int one = 1; require(fds[i] >= 0 && ::setsockopt(fds[i], SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0, "bpf reuseport");
                sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(port);
                require(::bind(fds[i], reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0, "bpf bind");
                if (i == 0) { socklen_t l = sizeof(a); ::getsockname(fds[0], reinterpret_cast<sockaddr*>(&a), &l); port = ntohs(a.sin_port); }
                require(!platform::attach_quic_reuseport_cid_bpf(fds[i], 4), "bpf attach");
            }
            sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK); dst.sin_port = htons(port);
            for (int kind = 0; kind < 2; ++kind) for (std::uint8_t idx = 0; idx < 4; ++idx) {
                int s = (kind == 0 && (idx & 1)) ? open_nb_sock(SOCK_DGRAM) : cli;
                std::array<std::uint8_t, 16> p{}; p[0] = kind ? 0x40 : 0xc0; p[4] = 1; p[5] = 8; p[kind ? 1 : 6] = idx;
                require(::sendto(s, p.data(), p.size(), 0, reinterpret_cast<sockaddr const*>(&dst), sizeof(dst)) == 16, "bpf send");
                if (s != cli) ::close(s);
                pollfd pf{fds[idx], POLLIN, 0}; std::array<std::uint8_t, 16> rx{};
                require(::poll(&pf, 1, 200) > 0 && ::recv(fds[idx], rx.data(), rx.size(), 0) == 16 && rx[kind ? 1 : 6] == idx, "bpf loopback worker routing");
            }
            // P4B-M4: empty-DCID long header (pkt[5]==0) & short (<7B) packets fall back to RXHASH without dropping.
            for (std::vector<std::uint8_t> edge : {std::vector<std::uint8_t>{0xc0,0,0,0,1,0,9,9}, std::vector<std::uint8_t>{0xc0,0,0,0,1}, std::vector<std::uint8_t>{0x40}}) {
                require(::sendto(cli, edge.data(), edge.size(), 0, reinterpret_cast<sockaddr const*>(&dst), sizeof(dst)) == static_cast<ssize_t>(edge.size()), "bpf edge send");
                std::array<pollfd, 4> pfs{}; for (std::size_t i = 0; i < 4; ++i) pfs[i] = {fds[i], POLLIN, 0};
                require(::poll(pfs.data(), 4, 200) > 0, "bpf edge delivered");
                for (std::size_t i = 0; i < 4; ++i) if (pfs[i].revents & POLLIN) { std::array<std::uint8_t, 16> rx{}; (void)::recv(fds[i], rx.data(), rx.size(), 0); }
            }
            ::close(cli); for (int f : fds) ::close(f);
        }
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        auto cred = fx.credential(); relay::Server parent;
        relay::TuicHost host(parent, cred, {{*uuid, "audit-secret-pass", "u1"}}, tuic::ClientTransportOptions{});
        require(!host.start({io::ipv4_address::loopback(), 0}, 257).has_value(), "workers > 256 rejected");
        require(!host.queue_outbound_probe(std::make_shared<relay::OutboundProbe>()), "probe rejected when stopped");
        auto bound = host.start({io::ipv4_address::loopback(), 0}, 4); require(bound.has_value() && *bound != 0, "4-worker TUIC start");
        NatRebindProxy nat(*bound); io::io_context ctx;
        auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false, tuic::ClientTransportOptions{}, tls::Fingerprint::chrome);
        require(prof.has_value(), "nat prof");
        tuic::Client<> client(ctx, **prof);
        require(client.start({io::ipv4_address::loopback(), nat.front_port}).has_value(), "nat client start");
        bool ok = false;
        auto ops = [&]() -> capy::task<capy::results<>> {
            struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
            auto dl = Clock::now() + std::chrono::seconds(10); require(co_await client.ready(dl), "nat ready");
            tuic::TargetAddress u_dst{tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, udp_echo.port};
            tuic::TargetAddress t_dst{tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, tcp_echo.port};
            for (int round = 0; round < 6; ++round) {
                if (round > 0) nat.trigger_rebind();
                std::string msg = "nat-rebind-" + std::to_string(round);
                require(client.send_udp(1, u_dst, as_u8(msg)), "nat udp send");
                auto pkt = co_await client.wait_udp(dl); require(pkt && payload_sv(pkt->payload) == msg, "nat udp echo");
                auto ch = client.open_channel(t_dst); require(ch.has_value(), "nat tcp open");
                require(co_await (*ch)->send(as_u8(msg)) && co_await (*ch)->close_output(), "nat tcp send");
                std::array<std::uint8_t, 64> b{}; std::string rx;
                for (;;) { auto n = co_await (*ch)->read(b); require(n.has_value(), "nat tcp read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
                require(rx == msg, "nat tcp echo");
            }
            ok = true; co_return capy::results<>{};
        };
        capy::run_async(ctx.get_executor())(run_tuic_pair(client, ops()));
        ctx.run(); host.stop();
        require(ok && host.healthy() && !host.queue_outbound_probe(std::make_shared<relay::OutboundProbe>()), "4-worker TUIC NAT migration");
        // F3-M4: 4-worker Linux TuicHost shares 0-RTT tickets across workers when loopback BPF hashes fresh DCIDs.
        {
            relay::Server parent0;
            relay::TuicHost host0(parent0, cred, {{*uuid, "audit-secret-pass", "u1"}}, tuic::ClientTransportOptions{.zero_rtt_handshake = true});
            auto b0 = host0.start({io::ipv4_address::loopback(), 0}, 4); require(b0.has_value() && *b0 != 0, "4-worker 0-RTT TUIC start");
            auto p0 = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.zero_rtt_handshake = true}, tls::Fingerprint::native);
            require(p0.has_value(), "4-worker 0-RTT prof");
            for (int round = 0; round < 9; ++round) {
                io::io_context rctx; tuic::Client<> cli(rctx, **p0);
                require(cli.start({io::ipv4_address::loopback(), *b0}).has_value(), "4-worker 0-RTT client start");
                bool round_ok = false;
                auto rops = [&]() -> capy::task<capy::results<>> {
                    struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{cli};
                    auto dl = Clock::now() + std::chrono::seconds(8); require(co_await cli.ready(dl), "4-worker 0-RTT ready");
                    if (round > 0) require(cli.early_offered(), "4-worker 0-RTT offered");
                    auto ch = cli.open_channel({tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, tcp_echo.port}); require(ch.has_value(), "4-worker 0-RTT open");
                    std::string msg = "mw-0rtt-" + std::to_string(round);
                    require(co_await (*ch)->send(as_u8(msg)) && co_await (*ch)->close_output(), "4-worker 0-RTT send");
                    std::array<std::uint8_t, 64> b{}; std::string rx;
                    for (;;) { auto n = co_await (*ch)->read(b); require(n.has_value(), "4-worker 0-RTT read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
                    (void)co_await io::delay(std::chrono::milliseconds(50));
                    round_ok = (rx == msg) && cli.authenticated() && (round == 0 || cli.early_accepted());
                    co_return capy::results<>{};
                };
                capy::run_async(rctx.get_executor())(run_tuic_pair(cli, rops()));
                rctx.run();
                require(round_ok, "4-worker 0-RTT round accepted across workers");
            }
            host0.stop(); require(host0.healthy(), "4-worker 0-RTT host healthy");
        }
        std::println("  [tuic-cid-bpf] 4-worker loopback BPF spread + 6x NAT migration + 8x cross-worker 0-RTT PASSED");
    }
#endif

    auto test_multiworker_traffic_visibility(Fixture const& fx, UdpEcho& udp_echo, TcpServer& tcp_stall) -> void {
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        auto cred = fx.credential();
        {
            relay::Server parent; require(parent.enable_traffic_stats(64), "tuic enable traffic stats");
            relay::TuicHost host(parent, cred, {{*uuid, "audit-secret-pass", "u1"}}, tuic::ClientTransportOptions{});
#if defined(__linux__)
            constexpr unsigned kTuicWorkers = 4;
#else
            constexpr unsigned kTuicWorkers = 1;
#endif
            auto bound = host.start({io::ipv4_address::loopback(), 0}, kTuicWorkers); require(bound.has_value(), "tuic mw traffic start");
            auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false, tuic::ClientTransportOptions{}, tls::Fingerprint::chrome);
            require(prof.has_value(), "tuic mw prof");
            io::io_context ctx; tuic::Client<> client(ctx, **prof);
            require(client.start({io::ipv4_address::loopback(), *bound}).has_value(), "tuic mw client");
            bool closed_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                auto dl = Clock::now() + std::chrono::seconds(8); require(co_await client.ready(dl), "tuic mw ready");
                auto ch = client.open_channel({tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, tcp_stall.port});
                require(ch.has_value() && co_await (*ch)->send(as_u8("hold")), "tuic mw tcp send");
                require(client.send_udp(7, {tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, udp_echo.port}, as_u8("udp-vis")), "tuic mw udp send");
                require((co_await client.wait_udp(dl)).has_value(), "tuic mw udp echo");
                std::uint64_t tcp_id = 0, udp_id = 0;
                for (int i = 0; i < 40 && (!tcp_id || !udp_id); ++i) {
                    for (auto const& r : parent.traffic_snapshot().active) {
                        if (r.protocol == relay::TrafficProtocol::tuic) tcp_id = r.id;
                        if (r.protocol == relay::TrafficProtocol::tuic_udp) udp_id = r.id;
                    }
                    if (!tcp_id || !udp_id) (void)co_await io::delay(std::chrono::milliseconds(10));
                }
                require(tcp_id != 0 && udp_id != 0, "4-worker TUIC TCP+UDP visible in parent traffic_snapshot");
                require(parent.request_traffic_close(tcp_id) == relay::TrafficCloseRequest::queued, "close tuic tcp");
                require(parent.request_traffic_close(udp_id) == relay::TrafficCloseRequest::queued, "close tuic udp");
                std::array<std::uint8_t, 32> b{};
                auto r = co_await (*ch)->read(b); require(!r || *r == 0, "closed tuic tcp reaches EOF/reset");
                for (int i = 0; i < 40 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(std::chrono::milliseconds(20));
                closed_ok = parent.traffic_snapshot().active.empty() && parent.traffic_snapshot().bytes.upload() > 0;
                co_return capy::results<>{};
            };
            capy::run_async(ctx.get_executor())(run_tuic_pair(client, ops()));
            ctx.run(); host.stop();
            require(closed_ok && host.healthy(), "4-worker TUIC TrafficRegistry visibility & close");
        }
        {
            auto pw = hysteria2::Password::create(as_u8("audit-secret-pass")); require(pw.has_value(), "hy2 pw");
            std::array<hysteria2::Password, 1> pws{std::move(*pw)}; std::array<std::string, 1> names{"u1"};
            relay::Server parent; require(parent.enable_traffic_stats(64), "hy2 enable traffic stats");
            relay::Hysteria2Host host(parent, cred, pws, names);
            auto bound = host.start(0, false, 2); require(bound.has_value(), "hy2 2-worker start");
            auto cprof = hysteria2::ClientProfile::load("localhost", fx.cert_file, fx.pass_file); require(cprof.has_value(), "hy2 cprof");
            io::io_context ctx; hysteria2::Client client(ctx, **cprof);
            require(client.start({io::ipv4_address::loopback(), *bound}).has_value(), "hy2 client start");
            bool hy2_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { hysteria2::Client& c; ~Fin() { c.finish(); c.joined(); } } fin{client};
                require(co_await client.ready(Clock::now() + std::chrono::seconds(8)), "hy2 ready");
                auto s = client.open_tcp("127.0.0.1:" + std::to_string(tcp_stall.port)); require(s.has_value(), "hy2 open tcp");
                (void)client.application().send(*s, as_u8("hy2-hold"), true); client.driver().notify();
                std::uint64_t hy2_id = 0;
                for (int i = 0; i < 60 && !hy2_id; ++i) {
                    for (auto const& r : parent.traffic_snapshot().active)
                        if (r.protocol == relay::TrafficProtocol::hysteria2) hy2_id = r.id;
                    if (!hy2_id) (void)co_await io::delay(std::chrono::milliseconds(15));
                }
                require(hy2_id != 0, "2-worker Hysteria2 TCP visible in parent traffic_snapshot");
                require(parent.request_traffic_close(hy2_id) == relay::TrafficCloseRequest::queued, "close hy2 tcp");
                for (int i = 0; i < 60 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(std::chrono::milliseconds(20));
                hy2_ok = parent.traffic_snapshot().active.empty(); co_return capy::results<>{};
            };
            auto run_h = [](hysteria2::Client& c, capy::task<capy::results<>> t) -> capy::task<> { (void)co_await capy::when_all(c.run(), std::move(t)); };
            capy::run_async(ctx.get_executor())(run_h(client, ops()));
            ctx.run(); host.stop();
            require(hy2_ok && host.healthy(), "2-worker Hysteria2 TrafficRegistry visibility & close");
        }
        std::println("  [multiworker-traffic] 4-worker TUIC & 2-worker Hy2 TrafficRegistry visibility + close PASSED");
    }
#endif

    auto test_pass2_reload_and_kdl_escape() -> void {
        static_assert(noexcept(cli::run_detail::compact_reload_identity_equals(std::string_view{}, std::string_view{})));
        std::string small = "short-identity", large(8192, 'k');
        require(cli::run_detail::compact_reload_identity_equals(small, cli::run_detail::compact_reload_identity(small)), "short id eq");
        require(!cli::run_detail::compact_reload_identity_equals("other", cli::run_detail::compact_reload_identity(small)), "short id neq");
        auto comp = cli::run_detail::compact_reload_identity(large);
        require(comp.size() == 33 && cli::run_detail::compact_reload_identity_equals(large, comp), "large id eq");
        large[4000] = 'x';
        require(!cli::run_detail::compact_reload_identity_equals(large, comp), "large id neq");
        cli::ProxyProviderManager mgr;
        std::string escaped_kdl =
            "\"\\u{70}roxy-providers\" { provider \"p1\" type=\"file\" path=\"/nonexistent/must-parse-not-skip.txt\"; }\n"
            "outbounds { outbound \"direct\" type=\"direct\"; }\nrouting { final \"direct\"; }\n";
        require(!mgr.prepare_candidate(escaped_kdl, "/tmp/test.kdl", false, false).has_value(),
            "Unicode-escaped proxy-providers node must NOT be fast-skipped");
        platform::reclaim_allocator_memory(true);
        std::println("  [pass2-audit] noexcept reload identity + KDL unicode-escape guard PASSED");
    }
}

int main() {
    test_pass2_reload_and_kdl_escape();
#if !defined(_WIN32)
    Fixture fx; UdpEcho udp_echo; TcpServer tcp_echo(false), tcp_stall(true);
    test_tuic_preauth_hardening(fx, tcp_echo);
#if defined(__linux__)
    test_tuic_nat_migration_and_bpf(fx, udp_echo, tcp_echo);
#else
    require(platform::attach_quic_reuseport_cid_bpf(-1, 4) == std::errc::operation_not_supported, "bpf non-linux");
#endif
    test_multiworker_traffic_visibility(fx, udp_echo, tcp_stall);
#endif
    std::println("quic_audit_regression_unit: ALL PASSED");
    return 0;
}
