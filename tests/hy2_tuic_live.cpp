#include "../include/nexus/protocol_quic_profile.h"
import std;
import plugin.tuic.profile;
import quic.transport_options;
import relay.quic_application_profile;
import relay.quic_application_gateway;
import relay.quic_application_routes;
import relay.quic_application_stream;
import relay.quic_application_client;
import relay.quic_application_channel;
import relay.quic_application_host;
import config;
import crypto;
import http.header;
import net.datagram_driver;
import quic.cid_registry;
import quic.connection;
import quic.datagram_port;
import quic.datagram_session;
import quic.http3;
import quic.http3_headers;
import quic.native_memory;
import quic.server_early_data;
import relay;
import tls.fingerprint;
import tls.server_credential;
import nghttp3;
import ngtcp2;
import capy;
import corosio;

#include "support/quic_application_fixture.hpp"
#include "support/quic_echo.hpp"
namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    struct TempDir {
        std::filesystem::path dir;
        std::string cert, key, pass, uuid;
        TempDir(std::filesystem::path d, std::string c, std::string k, std::string p, std::string u)
            : dir(std::move(d)), cert(std::move(c)), key(std::move(k)), pass(std::move(p)), uuid(std::move(u)) {}
        TempDir(TempDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert(std::move(o.cert)), key(std::move(o.key)), pass(std::move(o.pass)), uuid(std::move(o.uuid)) {}
        TempDir& operator=(TempDir&&) = delete;
        ~TempDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp() -> std::optional<TempDir> {
        auto dir = std::filesystem::temp_directory_path() /
            ("nexus-w31-hy2-tuic-live-" + std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string(),
            (dir / "pass.txt").string(), (dir / "uuid.txt").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key, out.cert);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        std::ofstream(out.pass) << "test-secret-pass\n";
        std::ofstream(out.uuid) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(out.pass, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(out.uuid, priv, std::filesystem::perm_options::replace);
        return out;
    }

    auto read_bytes(std::string const& p) -> ::crypto::Bytes {
        std::ifstream f(p, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    struct H3ProbeApp {
        using Transport = quic::Connection<qa::ClientProfile::Tls, H3ProbeApp>;
        using Http3 = quic::Http3<H3ProbeApp>;
        qa::ClientProfile::Tls& tls;
        capy::async_event& ev;
        quic::CidRegistry<1, 8>& reg;
        quic::SessionHandle owner;
        nghttp3::nghttp3_mem mem;
        Http3 h3{*this};
        Transport* transport = nullptr;
        bool handshake = false, stopping_ = false, done = false;
        std::string req_method, req_path, req_auth;
        quic::Http3Headers<> rx_headers;
        std::string rx_body;
        std::uint64_t now_ns = 0;

        auto attach(Transport& t) noexcept -> void { transport = &t; }
        auto time(std::uint64_t t) noexcept -> void { now_ns = t; }
        auto request_stop() noexcept -> void { stopping_ = true; h3.stop(); ev.set(); }
        auto stopping() const noexcept -> bool { return stopping_; }
        auto joined() noexcept -> void {}
        auto drain() noexcept -> void { h3.stop(); }
        auto add_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return reg.insert(owner, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure;
        }
        auto remove_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id) noexcept -> int { (void)reg.remove(owner, {id.data, id.datalen}); return 0; }
        auto handshake_confirmed(Transport&) noexcept -> int { return 0; }
        auto handshake_complete(Transport& t) -> int {
            handshake = true;
            nghttp3::nghttp3_settings s{}; nghttp3::nghttp3_settings_default_versioned(nghttp3::settings_version, &s);
            if (auto e = h3.start(false, s, mem)) return e;
            std::array<std::int64_t, 3> uni{};
            for (auto& id : uni) if (auto e = ngtcp2::ngtcp2_conn_open_uni_stream(t.native(), &id, nullptr)) return e;
            if (auto e = h3.bind(uni[0], uni[1], uni[2])) return e;
            std::int64_t sid = -1;
            if (auto e = ngtcp2::ngtcp2_conn_open_bidi_stream(t.native(), &sid, nullptr)) return e;
            std::vector<nghttp3::nghttp3_nv> nvs;
            auto push = [&](std::string_view k, std::string_view v) {
                nvs.push_back({reinterpret_cast<std::uint8_t const*>(k.data()), reinterpret_cast<std::uint8_t const*>(v.data()), k.size(), v.size(), 0});
            };
            push(":method", req_method); push(":scheme", "https"); push(":authority", "localhost"); push(":path", req_path);
            if (!req_auth.empty()) push("hysteria-auth", req_auth);
            if (auto e = h3.request(sid, nvs)) return e;
            ev.set(); return 0;
        }
        auto stream_data(Transport& t, std::uint32_t flags, std::int64_t id, std::uint64_t, std::span<std::uint8_t const> b, void*) -> int {
            auto n = h3.read(id, b, (flags & ngtcp2::stream_data_flag_fin) != 0, now_ns);
            if (!n) return ngtcp2::err_callback_failure;
            auto e = ngtcp2::ngtcp2_conn_extend_max_stream_offset(t.native(), id, *n);
            if (!e) ngtcp2::ngtcp2_conn_extend_max_offset(t.native(), *n);
            ev.set(); return e;
        }
        auto stream_acked(Transport&, std::int64_t id, std::uint64_t, std::uint64_t sz, void*) -> int { return h3.active() ? h3.acknowledged(id, sz) : 0; }
        auto stream_close(Transport&, std::uint32_t f, std::int64_t id, std::uint64_t r, std::uint64_t tx, void*) -> int { return h3.active() ? h3.close_stream(f, id, r, tx) : 0; }
        auto stream_reset(Transport&, std::int64_t id, std::uint64_t, std::uint64_t, void*) -> int { return h3.shutdown_read(id); }
        auto stop_sending(Transport&, std::int64_t id, std::uint64_t, void*) -> int { h3.shutdown_write(id); return 0; }
        auto stream_limit(Transport&, std::int64_t id, std::uint64_t, void*) -> int { return h3.active() ? h3.unblock(id) : 0; }
        auto stream_limit(Transport&, bool, std::uint64_t) -> int { return 0; }
        auto datagram(Transport&, std::span<std::uint8_t const>) -> int { return 0; }
        auto connection_closed(Transport&, int) noexcept -> void { h3.stop(); tls.cancel(); stopping_ = true; ev.set(); }
        auto closing(Http3&, int) noexcept -> bool { return true; }
        auto connection_closed(Http3&, int) noexcept -> void { rx_headers.clear(); }
        auto begin_headers(Http3&, std::int64_t, bool, void*) -> int { rx_headers.clear(); return 0; }
        auto header(Http3&, std::int64_t, std::int32_t, nghttp3::nghttp3_rcbuf* k, nghttp3::nghttp3_rcbuf* v, std::uint8_t, bool, void*) -> int { return rx_headers.append(k, v) ? 0 : nghttp3::err_callback_failure; }
        auto end_headers(Http3&, std::int64_t, bool, bool, void*) -> int { return 0; }
        auto data(Http3&, std::int64_t id, std::span<std::uint8_t const> b, void*) -> int {
            rx_body.append(reinterpret_cast<char const*>(b.data()), b.size());
            auto e = ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport->native(), id, b.size());
            if (!e) ngtcp2::ngtcp2_conn_extend_max_offset(transport->native(), b.size());
            return e;
        }
        auto deferred_consume(Http3&, std::int64_t id, std::size_t n, void*) -> int {
            auto e = ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport->native(), id, n);
            if (!e) ngtcp2::ngtcp2_conn_extend_max_offset(transport->native(), n);
            return e;
        }
        auto data_acked(Http3&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto end_stream(Http3&, std::int64_t, void*) -> int { done = true; ev.set(); return 0; }
        auto stream_closed(Http3&, std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stop_sending(Http3&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto reset_stream(Http3&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto shutdown(Http3&, std::int64_t) -> int { return 0; }
        auto settings(Http3&, nghttp3::nghttp3_settings const&) -> int { return 0; }
        auto read_data(Http3&, std::int64_t, std::span<nghttp3::nghttp3_vec>, std::uint32_t&, void*) -> nghttp3::nghttp3_ssize { return nghttp3::err_wouldblock; }
        auto output(std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path = nullptr) -> std::expected<std::size_t, int> {
            now_ns = now;
            if (h3.active()) {
                std::array<nghttp3::nghttp3_vec, 16> v{};
                auto p = h3.write(v); if (!p) return std::unexpected(p.error());
                if (p->stream != -1) {
                    std::array<ngtcp2::ngtcp2_vec, 16> d{};
                    for (std::size_t i = 0; i < p->vectors; ++i) d[i] = {v[i].base, v[i].len};
                    auto r = transport->write_stream(out, path, nullptr, p->stream, std::span(d).first(p->vectors), p->fin, now);
                    if (!r) { if (r.error() != ngtcp2::err_stream_data_blocked) return std::unexpected(r.error()); h3.block(p->stream); }
                    else { if (r->stream_bytes >= 0) (void)h3.accepted(p->stream, r->stream_bytes); if (r->packet_bytes) return r->packet_bytes; }
                }
            }
            return transport->write_packet(out, path, nullptr, now);
        }
    };

    auto test_live_hy2_masquerade(TempDir const& tmp) -> int {
        auto cert = read_bytes(tmp.cert), key = read_bytes(tmp.key);
        auto cred = tls::ServerCredential::create_file_contents(cert, key);
        ::crypto::cleanse(key);
        if (!cred) return 60;
        auto srv = relay::Server::create();
        if (!srv) return 62;
        auto server = qt::server_profile(*cred,{},tmp.pass,R"(masquerade {
            type "string"
            content "welcome-decoy-body"
            status 200
            header "server" "decoy-h3"
            header "x-decoy" "1"
        })");
        qa::Host host(**srv,*server);
        auto bound = host.start({io::ipv4_address::loopback(),0},1);
        if (!bound) return 63;

        auto probe = [&](std::string method, std::string path, std::string auth_hdr) -> int {
            auto cprof = qt::client_profile(tmp.cert,{},tmp.pass);
            if (!cprof) return 64;
            io::io_context ctx;
            io::udp_socket sock(ctx);
            if (sock.open(io::family::v4) || sock.bind({io::ipv4_address::loopback(), 0})) return 65;
            auto local = sock.local_endpoint();
            io::endpoint peer{io::ipv4_address::loopback(), *bound};
            struct F {
                using Session = quic::DatagramSession<qa::ClientProfile::Tls, H3ProbeApp>;
                auto admit(ngtcp2::ngtcp2_pkt_hd const&, io::endpoint const&, Clock::time_point) const noexcept -> bool { return false; }
                auto create(quic::SessionHandle, quic::CidRegistry<1, 8>&, std::span<std::uint8_t const>, ngtcp2::ngtcp2_pkt_hd const&, io::endpoint const&, Clock::time_point) noexcept -> std::expected<Session*, int> { return std::unexpected(ngtcp2::err_callback_failure); }
                auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return true; }
                auto failed(quic::SessionHandle, int) noexcept -> void {}
                auto destroy(quic::SessionHandle, Session&) noexcept -> void {}
            } fac;
            quic::DatagramPort<F, 1, 8, 8, false> port(fac);
            net::DatagramDriver<decltype(port), io::udp_socket> drv(sock, port);
            auto slot = port.registry().reserve(); if (!slot) return 66;
            std::array<std::uint8_t, 8> sc{}; std::array<std::uint8_t, 16> dc{};
            (void)::crypto::random_bytes(sc); (void)::crypto::random_bytes(dc);
            if (!port.registry().insert(*slot, sc)) return 67;
            auto tls_cli = (*cprof)->tls_client(peer,nullptr);
            if (!tls_cli) return 68;
            quic::NativeMemory<> mem(4 * 1024 * 1024);
            H3ProbeApp app{**tls_cli, drv.changed(), port.registry(), *slot, mem.http3()};
            app.req_method = std::move(method); app.req_path = std::move(path); app.req_auth = std::move(auth_hdr);
            quic::DatagramSession<qa::ClientProfile::Tls, H3ProbeApp> sess(**tls_cli, app, local);
            auto st = quic::TransportProfile<16, 16384>::settings({});
            auto pm = quic::TransportProfile<16, 16384>::parameters({});
            ngtcp2::ngtcp2_cid s_cid{}, d_cid{};
            ngtcp2::ngtcp2_cid_init(&s_cid, sc.data(), sc.size());
            ngtcp2::ngtcp2_cid_init(&d_cid, dc.data(), dc.size());
            if (sess.start(false, d_cid, s_cid, peer, *st, *pm, mem.transport(), Clock::now())) return 69;
            if (!port.attach(*slot, sess)) return 70;
            int out_rc = 71;
            auto wait_done = [&]() -> capy::task<capy::results<>> {
                auto dl = Clock::now() + std::chrono::seconds(4);
                while (!app.done && !app.stopping() && Clock::now() < dl) {
                    drv.changed().clear();
                    auto [ec] = co_await io::timeout(drv.changed().wait(), dl);
                    if (ec) break;
                }
                if (!app.done) out_rc = 71;
                else {
                    out_rc = 0;
                    bool saw_200 = false, saw_decoy = false;
                    for (auto const& f : app.rx_headers.fields()) {
                        if (f.name.starts_with("hysteria-")) out_rc = 72;
                        if (f.name == ":status" && f.value == "200") saw_200 = true;
                        if (f.name == "server" && f.value == "decoy-h3") saw_decoy = true;
                    }
                    if (!out_rc && (!saw_200 || !saw_decoy || app.rx_body != "welcome-decoy-body")) out_rc = 73;
                }
                drv.finish();
                co_return capy::results<>{};
            };
            auto pair = [&]() -> capy::task<> { (void)co_await capy::when_all(drv.run(),wait_done()); };
            capy::run_async(ctx.get_executor())(pair());
            ctx.run_for(std::chrono::seconds(5));
            port.request_stop(); drv.finish(); port.stop(); sock.close();
            (void)port.registry().release(*slot);
            return out_rc;
        };
        if (int r = probe("GET", "/index.html", ""); r) return r;
        if (int r = probe("POST", "/auth", "wrong-password"); r) return r + 100;
        host.stop();
        return 0;
    }

    auto test_tuic_zero_rtt(TempDir const& tmp) -> int {
        quic::EarlyDataTicketStore<8> store;
        std::array<std::uint8_t, 32> fake_id{}; fake_id[0] = 7;
        if (!store.try_consume_early(fake_id) || store.try_consume_early(fake_id)) return 80;

        auto cert = read_bytes(tmp.cert), key = read_bytes(tmp.key);
        auto cred = tls::ServerCredential::create_file_contents(cert, key);
        ::crypto::cleanse(key);
        if (!cred) return 81;
        io::io_context ctx;
        qt::Echo echo(ctx);
        relay::Server parent;
        auto server = qt::server_profile(*cred,tmp.uuid,tmp.pass,"zero-rtt-handshake #true");
        qa::Host listener(parent,*server);
        auto bound = listener.start({io::ipv4_address::loopback(),0},1);
        if (!bound) return 83;
        io::endpoint peer{io::ipv4_address::loopback(),*bound};
        int rc = 0;
        bool completed{};
        auto run_rounds = [&]() -> capy::task<> {
            qt::Echo::Stop stop{echo};
            auto prof = qt::client_profile(tmp.cert,tmp.uuid,tmp.pass,tls::Fingerprint::native,"zero-rtt-handshake #true");
            if (!prof) { rc = 84; co_return; }
            auto run_one = [&](std::string_view tcp_msg, std::string_view udp_msg, bool expect_offered, bool expect_accepted, bool expect_rejected) -> capy::task<int> {
                auto dl = Clock::now() + std::chrono::seconds(5);
                qt::Signals events((*prof)->binding());
                qa::Client cli(ctx, **prof);
                if (!qt::start(cli,peer)) co_return 85;
                int local_rc = 0;
                auto ops = [&]() -> capy::task<capy::results<>> {
                    qt::Finish f{cli};
                    if (!co_await cli.ready(dl)) { local_rc = 86; co_return capy::results<>{}; }
                    if ((events.offered == 1) != expect_offered) { local_rc = 87; co_return capy::results<>{}; }
                    auto flow = qt::udp(cli);
                    auto ch = qt::tcp(cli,echo.tcp_peer,dl);
                    if (!ch) { local_rc = 88; co_return capy::results<>{}; }
                    if (!co_await (*ch)->send(as_u8(tcp_msg))) { local_rc = 89; co_return capy::results<>{}; }
                    if (!co_await (*ch)->close_output()) { local_rc = 90; co_return capy::results<>{}; }
                    if (!flow || !co_await qt::send(cli,*flow,echo.udp_peer,as_u8(udp_msg),dl)) { local_rc = 91; co_return capy::results<>{}; }
                    std::string rx;
                    std::array<std::uint8_t, 128> b{};
                    for (;;) {
                        auto n = co_await (*ch)->read(b);
                        if (!n) { local_rc = 92; co_return capy::results<>{}; }
                        if (*n == 0) break;
                        rx.append(reinterpret_cast<char const*>(b.data()), *n);
                    }
                    if (rx != tcp_msg) { local_rc = 93; co_return capy::results<>{}; }
                    auto pkt = co_await qt::receive(cli,*flow,dl);
                    if (!pkt || std::string_view(reinterpret_cast<char const*>(pkt->bytes.data()), pkt->bytes.size()) != udp_msg) {
                        local_rc = 94; co_return capy::results<>{};
                    }
                    (void)co_await io::delay(std::chrono::milliseconds(80));
                    if ((events.accepted == 1) != expect_accepted) { local_rc = 95; co_return capy::results<>{}; }
                    if ((events.rejected == 1) != expect_rejected) { local_rc = 96; co_return capy::results<>{}; }
                    co_return capy::results<>{};
                };
                (void)co_await capy::when_all(cli.run(), ops());
                co_return local_rc;
            };
            if (int r = co_await run_one("round1-1rtt-tcp", "round1-1rtt-udp", false, false, false); r) { rc = r; co_return; }
            if (server->tickets.size() == 0) { rc = 97; co_return; }
            if (int r = co_await run_one("round2-0rtt-accepted-tcp", "round2-0rtt-accepted-udp", true, true, false); r) { rc = r + 100; co_return; }
            // Verify 0-RTT UDP-over-stream reserves 1 pre-auth uni stream for Authenticate (R1A-M3).
            {
                auto uos_prof = qt::client_profile(tmp.cert,tmp.uuid,tmp.pass,tls::Fingerprint::native,
                    "zero-rtt-handshake #true; udp-over-stream #true");
                if (!uos_prof) { rc = 301; co_return; }
                auto dl = Clock::now() + std::chrono::seconds(5);
                // Seed a ticket first on uos_prof
                {
                    qa::Client seed(ctx, **uos_prof);
                    if (!qt::start(seed,peer)) { rc = 302; co_return; }
                    int s_rc = 0;
                    auto s_ops = [&]() -> capy::task<capy::results<>> {
                        qt::Finish f{seed};
                        if (!co_await seed.ready(dl)) { s_rc = 303; co_return capy::results<>{}; }
                        (void)co_await io::delay(std::chrono::milliseconds(80));
                        co_return capy::results<>{};
                    };
                    (void)co_await capy::when_all(seed.run(), s_ops());
                    if (s_rc) { rc = s_rc; co_return; }
                }
                qt::Signals events((*uos_prof)->binding());
                qa::Client cli(ctx, **uos_prof);
                if (!qt::start(cli,peer)) { rc = 304; co_return; }
                int u_rc = 0;
                auto u_ops = [&]() -> capy::task<capy::results<>> {
                    qt::Finish f{cli};
                    if (!co_await cli.ready(dl)) { u_rc = 305; co_return capy::results<>{}; }
                    if (!(events.offered == 1) || cli.application().authenticated()) { u_rc = 306; co_return capy::results<>{}; }
                    auto flow = qt::udp(cli);
                    if (!flow) { u_rc = 314; co_return capy::results<>{}; }
                    // Before Authenticate, this needs more than seven of the
                    // original 1200-byte streams. Reject it without queuing a prefix.
                    std::vector<std::uint8_t> too_many_early(9600, 0x5a);
                    if (qt::try_send(cli,*flow,echo.udp_peer,too_many_early) != NX_QUIC_BLOCKED) { u_rc = 313; co_return capy::results<>{}; }
                    int sent_early = 0;
                    for (int i = 0; i < 10; ++i) {
                        std::string m = "uos0-" + std::to_string(i);
                        if (qt::try_send(cli,*flow,echo.udp_peer,as_u8(m)) == NX_QUIC_OK) ++sent_early;
                    }
                    // Pre-auth uni stream limit is 8; 1 must remain reserved for Authenticate => at most 7 sent early.
                    if (sent_early == 0 || sent_early >= static_cast<int>(tuic_plugin::initial.uni_streams)) { u_rc = 307; co_return capy::results<>{}; }
                    // The local Authenticate write consumes the last pre-auth stream.
                    // Wait for server echoes and the accompanying stream credit before sending again.
                    bool sent_post = false, saw_post = false;
                    std::set<int> early_seen;
                    auto const expect_early = std::min<int>(sent_early, 4);
                    auto u_dl = Clock::now() + std::chrono::seconds(3);
                    while ((!saw_post || static_cast<int>(early_seen.size()) < expect_early) && Clock::now() < u_dl) {
                        auto pkt = co_await qt::receive(cli,*flow,u_dl);
                        if (!pkt) break;
                        std::string_view sv(reinterpret_cast<char const*>(pkt->bytes.data()), pkt->bytes.size());
                        if (sent_post && sv == "uos-post-auth") { saw_post = true; continue; }
                        if (!sv.starts_with("uos0-")) { u_rc = 311; co_return capy::results<>{}; }
                        int idx = -1;
                        auto [ptr, ec] = std::from_chars(sv.data() + 5, sv.data() + sv.size(), idx);
                        if (ec != std::errc{} || ptr != sv.data() + sv.size() || idx < 0 || idx >= sent_early) { u_rc = 312; co_return capy::results<>{}; }
                        early_seen.insert(idx);
                        if (!sent_post && static_cast<int>(early_seen.size()) >= expect_early) {
                            if (!cli.application().authenticated() || !(events.accepted == 1)) { u_rc = 308; co_return capy::results<>{}; }
                            sent_post = co_await qt::send(cli,*flow,echo.udp_peer,as_u8("uos-post-auth"),u_dl);
                            if (!sent_post) { u_rc = 309; co_return capy::results<>{}; }
                        }
                    }
                    if (!saw_post || static_cast<int>(early_seen.size()) < expect_early) { u_rc = 310; co_return capy::results<>{}; }
                    co_return capy::results<>{};
                };
                (void)co_await capy::when_all(cli.run(), u_ops());
                if (u_rc) { rc = u_rc; co_return; }
            }
            // F3-M3: 0-RTT early stream > 16 KiB pre-auth window must reserve Authenticate credit and never stall.
            {
                auto dl = Clock::now() + std::chrono::seconds(5);
                qt::Signals events((*prof)->binding());
                qa::Client cli(ctx, **prof);
                if (!qt::start(cli,peer)) { rc = 320; co_return; }
                int m3_rc = 0;
                auto m3_ops = [&]() -> capy::task<capy::results<>> {
                    qt::Finish f{cli};
                    if (!co_await cli.ready(dl)) { m3_rc = 321; co_return capy::results<>{}; }
                    if (!(events.offered == 1) || cli.application().authenticated()) { m3_rc = 322; co_return capy::results<>{}; }
                    auto ch = qt::tcp(cli,echo.tcp_peer,dl);
                    if (!ch) { m3_rc = 323; co_return capy::results<>{}; }
                    std::string big(24 * 1024, 'E');
                    if (!co_await (*ch)->send(as_u8(big)) || !co_await (*ch)->close_output()) { m3_rc = 324; co_return capy::results<>{}; }
                    std::string rx; std::array<std::uint8_t, 2048> b{};
                    for (;;) {
                        auto n = co_await (*ch)->read(b);
                        if (!n) { m3_rc = 325; co_return capy::results<>{}; }
                        if (*n == 0) break;
                        rx.append(reinterpret_cast<char const*>(b.data()), *n);
                    }
                    if (rx != big || !cli.application().authenticated() || !(events.accepted == 1)) { m3_rc = 326; co_return capy::results<>{}; }
                    co_return capy::results<>{};
                };
                (void)co_await capy::when_all(cli.run(), m3_ops());
                if (m3_rc) { rc = m3_rc; co_return; }
            }
            server->tickets.clear();
            if (int r = co_await run_one("round3-0rtt-rejected-1rtt-tcp", "round3-0rtt-rejected-1rtt-udp", true, false, true); r) { rc = r + 200; co_return; }
            completed = true;
        };

        capy::run_async(ctx.get_executor())(run_rounds());
        ctx.run_for(std::chrono::seconds(30));
        listener.stop();
        if (!rc && (!completed || !listener.healthy())) return 327;
        return rc;
    }
}

auto main() -> int {
    auto tmp = make_temp();
    if (!tmp) return 1;
    if (int r = test_live_hy2_masquerade(*tmp); r) { std::println("Live Hy2 masquerade test failed: {}", r); return r; }
    if (int r = test_tuic_zero_rtt(*tmp); r) { std::println("TUIC 0-RTT test failed: {}", r); return r; }
    std::println("Wave 31 Track 31D live tests (Hy2 H3 masquerade + TUIC v5 0-RTT accept & reject fallback) passed");
    return 0;
}
