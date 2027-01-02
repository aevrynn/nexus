#include "../include/nexus/protocol_quic_profile.h"
// Multi-worker single-acceptor IOCP-style handoff + QUIC child TrafficRegistry unit tests.

import std;
import capy;
import corosio;
import dns.local_config;
import relay;
#if !defined(_WIN32) && defined(NEXUS_ENABLE_TUIC) && defined(NEXUS_ENABLE_HY2)
import config;
import relay.quic_application_profile;
import relay.quic_application_gateway;
import relay.quic_application_routes;
import relay.quic_application_stream;
import relay.quic_application_client;
import relay.quic_application_channel;
import relay.quic_application_host;
import tls.fingerprint;
import tls.server_credential;
#include "support/quic_application_fixture.hpp"
#endif

namespace io = ::corosio;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {
    void require(bool cond, std::string_view msg) { if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); } }
    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto count_open_fds() -> std::size_t {
#if defined(__linux__)
        return static_cast<std::size_t>(std::ranges::distance(
            std::filesystem::directory_iterator("/proc/self/fd"), std::filesystem::directory_iterator{}));
#else
        return 0;
#endif
    }

    struct EchoTarget {
        io::io_context ctx;
        io::tcp_acceptor acceptor{ctx};
        std::uint16_t port = 0;
        bool stall = false;
        std::atomic_bool stopping{false};
        std::vector<io::tcp_socket*> active_clients;
        std::thread worker;

        explicit EchoTarget(bool stall_mode = false) : stall(stall_mode) {
            require(!acceptor.open(io::family::v4), "echo open");
            require(!acceptor.bind({io::ipv4_address::loopback(), 0}), "echo bind");
            port = acceptor.local_endpoint().port();
            require(port != 0 && !acceptor.listen(256), "echo listen");
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(accept_loop());
            worker = std::thread([this] { (void)ctx.run(); });
        }
        auto handle_client(io::tcp_socket sock) -> capy::task<> {
            struct Guard { EchoTarget* self; io::tcp_socket* s; ~Guard() { std::erase(self->active_clients, s); s->close(); } };
            active_clients.push_back(&sock);
            Guard guard{this, &sock};
            std::array<std::uint8_t, 4096> buf{};
            while (!stopping.load(std::memory_order_acquire)) {
                auto [ec, n] = co_await sock.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (ec || n == 0) break;
                if (stall) continue;
                for (std::size_t off = 0; off < n; ) {
                    auto [wec, w] = co_await sock.write_some(capy::const_buffer(buf.data() + off, n - off));
                    if (wec || w == 0) co_return;
                    off += w;
                }
            }
        }
        auto accept_loop() -> capy::task<> {
            while (!stopping.load(std::memory_order_acquire)) {
                auto [ec, sock] = co_await acceptor.accept();
                if (ec || stopping.load(std::memory_order_acquire)) break;
                capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(handle_client(std::move(sock)));
            }
        }
        ~EchoTarget() {
            stopping.store(true, std::memory_order_release);
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                [](EchoTarget* self) -> capy::task<> {
                    self->acceptor.close();
                    auto copy = self->active_clients;
                    for (auto* s : copy) s->close();
                    co_return;
                }(this));
            if (worker.joinable()) worker.join();
        }
    };

    auto write_all(io::tcp_socket& sock, std::span<std::uint8_t const> data) -> capy::task<bool> {
        for (std::size_t off = 0; off < data.size(); ) {
            auto [ec, n] = co_await sock.write_some(capy::const_buffer(data.data() + off, data.size() - off));
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }

    auto read_exact(io::tcp_socket& sock, std::span<std::uint8_t> dst) -> capy::task<bool> {
        for (std::size_t off = 0; off < dst.size(); ) {
            auto [ec, n] = co_await sock.read_some(capy::mutable_buffer(dst.data() + off, dst.size() - off));
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }

    auto socks5_echo_once(io::io_context& ctx, std::uint16_t proxy_port, std::uint16_t target_port,
        std::string payload, std::string user = {}, std::string pass = {}) -> capy::task<bool> {
        io::tcp_socket sock(ctx);
        if (auto [ce] = co_await sock.connect({io::ipv4_address::loopback(), proxy_port}); ce) co_return false;
        std::array<std::uint8_t, 3> greet{5, 1, user.empty() ? std::uint8_t{0} : std::uint8_t{2}};
        std::array<std::uint8_t, 2> greply{};
        if (!co_await write_all(sock, greet) || !co_await read_exact(sock, greply) || greply[0] != 5 || greply[1] != greet[2]) co_return false;
        if (!user.empty()) {
            std::vector<std::uint8_t> auth{1, static_cast<std::uint8_t>(user.size())};
            auth.insert(auth.end(), user.begin(), user.end());
            auth.push_back(static_cast<std::uint8_t>(pass.size()));
            auth.insert(auth.end(), pass.begin(), pass.end());
            std::array<std::uint8_t, 2> areply{};
            if (!co_await write_all(sock, auth) || !co_await read_exact(sock, areply) || areply != std::array<std::uint8_t, 2>{1, 0}) co_return false;
        }
        std::array<std::uint8_t, 10> req{5, 1, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(target_port >> 8), static_cast<std::uint8_t>(target_port & 0xff)};
        std::array<std::uint8_t, 10> rep{};
        if (!co_await write_all(sock, req) || !co_await read_exact(sock, rep) || rep[0] != 5 || rep[1] != 0) co_return false;
        if (!co_await write_all(sock, as_u8(payload))) co_return false;
        std::string rx(payload.size(), '\0');
        if (!co_await read_exact(sock, {reinterpret_cast<std::uint8_t*>(rx.data()), rx.size()})) co_return false;
        sock.close();
        co_return rx == payload;
    }

    auto http_connect_echo_once(io::io_context& ctx, std::uint16_t proxy_port, std::uint16_t target_port, std::string payload) -> capy::task<bool> {
        io::tcp_socket sock(ctx);
        if (auto [ce] = co_await sock.connect({io::ipv4_address::loopback(), proxy_port}); ce) co_return false;
        auto req = std::format("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", target_port, target_port);
        if (!co_await write_all(sock, as_u8(req))) co_return false;
        std::string hdr; std::array<char, 256> chunk{};
        while (hdr.find("\r\n\r\n") == std::string::npos && hdr.size() < 4096) {
            auto [ec, n] = co_await sock.read_some(capy::mutable_buffer(chunk.data(), chunk.size()));
            if (ec || n == 0) co_return false;
            hdr.append(chunk.data(), n);
        }
        if (hdr.find("200") == std::string::npos || !co_await write_all(sock, as_u8(payload))) co_return false;
        std::string rx(payload.size(), '\0');
        if (!co_await read_exact(sock, {reinterpret_cast<std::uint8_t*>(rx.data()), rx.size()})) co_return false;
        sock.close();
        co_return rx == payload;
    }

    auto open_socks5_hold(io::io_context& ctx, std::uint16_t proxy_port, std::uint16_t stall_port) -> capy::task<std::optional<io::tcp_socket>> {
        io::tcp_socket s(ctx);
        if (auto [ce] = co_await s.connect({io::ipv4_address::loopback(), proxy_port}); ce) co_return std::nullopt;
        std::array<std::uint8_t, 3> g{5, 1, 0}; std::array<std::uint8_t, 2> gr{};
        std::array<std::uint8_t, 10> r{5, 1, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(stall_port >> 8), static_cast<std::uint8_t>(stall_port & 0xff)}, rp{};
        if (!co_await write_all(s, g) || !co_await read_exact(s, gr) || gr != std::array<std::uint8_t, 2>{5, 0} ||
            !co_await write_all(s, r) || !co_await read_exact(s, rp) || rp[0] != 5 || rp[1] != 0 ||
            !co_await write_all(s, as_u8("ping"))) co_return std::nullopt;
        co_return std::move(s);
    }

    auto test_tcp_handoff_120_concurrent(EchoTarget& echo, EchoTarget& stall) -> void {
        relay::Server server;
        require(server.set_session_limit(256) && server.enable_traffic_stats(64), "handoff limits & traffic stats");
        server.enable_single_acceptor_handoff_for_test(true);
        if (!server.set_proxy_request("module:socks5")) std::abort();
        auto port = server.start(0, relay::Inbound::mixed, 4);
        require(port.has_value() && *port != 0, "handoff 4-worker mixed start");

        constexpr std::size_t kTotal = 120, kPayloadBytes = 256;
        std::string const payload(kPayloadBytes, 'H');
        io::io_context cctx;
        std::atomic<std::size_t> completed{0}, passed{0};
        for (std::size_t i = 0; i < kTotal; ++i) {
            auto done = [&](bool ok) noexcept { if (ok) ++passed; if (++completed == kTotal) cctx.stop(); };
            auto err = [&](std::exception_ptr) noexcept { if (++completed == kTotal) cctx.stop(); };
            if ((i & 1u) == 0) capy::run_async(cctx.get_executor(), done, err)(socks5_echo_once(cctx, *port, echo.port, payload));
            else capy::run_async(cctx.get_executor(), done, err)(http_connect_echo_once(cctx, *port, echo.port, payload));
        }
        (void)cctx.run();
        require(passed.load() == kTotal, "all 120 concurrent SOCKS5+HTTP handoff echo connections passed");
        for (auto dl = Clock::now() + 2s; !server.traffic_snapshot().active.empty() && Clock::now() < dl; ) std::this_thread::sleep_for(5ms);
        require(server.traffic_snapshot().active.empty(), "batch-1 traffic rows cleared before hold phase");

        cctx.restart();
        std::vector<io::tcp_socket> held; held.reserve(8);
        bool vis_ok = false;
        auto hold_task = [&]() -> capy::task<> {
            for (int i = 0; i < 8; ++i) {
                auto s = co_await open_socks5_hold(cctx, *port, stall.port);
                require(s.has_value(), "hold socks5 handshake"); held.push_back(std::move(*s));
            }
            relay::TrafficSnapshot snap;
            for (int i = 0; i < 60 && (snap = server.traffic_snapshot()).active.size() < 8; ++i) (void)co_await io::delay(10ms);
            require(snap.active.size() == 8 && std::ranges::all_of(snap.active, [&](auto const& r) { return r.destination_port == stall.port; }),
                "exact 8 held handoff sessions visible in parent traffic_snapshot");
            std::uint64_t const target_id = snap.active.front().id;
            std::vector<std::uint64_t> remaining_ids;
            for (std::size_t i = 1; i < snap.active.size(); ++i) remaining_ids.push_back(snap.active[i].id);
            require(server.request_traffic_close(target_id) == relay::TrafficCloseRequest::queued, "handoff close-by-id queued");
            for (int i = 0; i < 60 && (snap = server.traffic_snapshot()).active.size() > 7; ++i) (void)co_await io::delay(20ms);
            bool const target_gone = std::ranges::none_of(snap.active, [&](auto const& r) { return r.id == target_id; });
            bool const others_present = std::ranges::all_of(remaining_ids, [&](std::uint64_t id) {
                return std::ranges::any_of(snap.active, [&](auto const& r) { return r.id == id; });
            });
            require(snap.active.size() == 7 && target_gone && others_present, "handoff close-by-id closed exact target session");
            require(server.close_group_sessions("", std::size_t{0}) == 7, "handoff close_group_sessions closed remaining 7");
            for (int i = 0; i < 60 && !server.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(20ms);
            vis_ok = server.traffic_snapshot().active.empty();
            for (auto& s : held) s.close();
            cctx.stop();
        };
        capy::run_async(cctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(hold_task());
        (void)cctx.run();
        require(vis_ok, "handoff active traffic visibility and close");

        auto counts = server.worker_session_counts_for_test();
        require(counts.size() == 4, "4 workers present");
        std::uint64_t sum = 0;
        for (auto n : counts) { require(n >= 25, "each handoff worker processed >= 25 sessions"); sum += n; }
        require(sum == kTotal + 8, "total dispatched sessions exact across 4 workers");

        auto snap_before = server.traffic_snapshot();
        require(snap_before.bytes.upload() >= kTotal * kPayloadBytes && snap_before.bytes.download() >= kTotal * kPayloadBytes, "handoff byte totals");
        server.stop();
        auto snap_after = server.traffic_snapshot();
        require(!server.healthy() && snap_after.active.empty() &&
            snap_after.bytes.upload() == snap_before.bytes.upload() && snap_after.bytes.download() == snap_before.bytes.download(),
            "post-stop detach_child folded upload & download bytes preserved");
        std::println("  [tcp-handoff-120] 4-worker single-acceptor ({}/{}/{}/{}) + TrafficRegistry fold PASSED",
            counts[0], counts[1], counts[2], counts[3]);
    }

    auto test_tcp_handoff_quota_and_shedding(EchoTarget& stall) -> void {
        relay::Server server;
        auto shed = std::make_shared<std::atomic_bool>(false);
        server.set_memory_shed(shed);
        require(server.set_session_limit(4) && server.enable_traffic_stats(8), "quota/shed setup");
        server.enable_single_acceptor_handoff_for_test(true);
        if (!server.set_proxy_request("module:socks5")) std::abort();
        auto port = server.start(0, relay::Inbound::request, 4);
        require(port.has_value() && *port != 0, "quota/shed 4-worker start");
        io::io_context ctx; bool ok = false;
        auto run = [&]() -> capy::task<> {
            std::vector<io::tcp_socket> held;
            for (int i = 0; i < 4; ++i) { auto s = co_await open_socks5_hold(ctx, *port, stall.port); require(s.has_value(), "quota fill 4"); held.push_back(std::move(*s)); }
            for (int i = 0; i < 40 && server.traffic_snapshot().active.size() < 4; ++i) (void)co_await io::delay(10ms);
            require(server.traffic_snapshot().active.size() == 4, "4 active sessions saturating quota");
            require(!(co_await open_socks5_hold(ctx, *port, stall.port)).has_value(), "5th connection rejected before queuing remote handoff");
            for (auto& s : held) s.close();
            held.clear();
            for (int i = 0; i < 60 && !server.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(15ms);
            require(server.traffic_snapshot().active.empty(), "quota drained after closing 4");
            shed->store(true, std::memory_order_release);
            require(!(co_await open_socks5_hold(ctx, *port, stall.port)).has_value(), "connection rejected under shedding_memory");
            shed->store(false, std::memory_order_release);
            auto recovered = co_await open_socks5_hold(ctx, *port, stall.port);
            require(recovered.has_value(), "connection accepted after clearing shedding_memory");
            recovered->close(); ok = true; ctx.stop();
        };
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(run());
        (void)ctx.run(); server.stop();
        require(ok, "quota & memory shedding enforcement on handoff acceptor");
        std::println("  [tcp-handoff-quota] acceptor pre-handoff quota + memory-shed gating PASSED");
    }

    auto test_tcp_handoff_stage_reload(EchoTarget& echo) -> void {
        auto admission = std::make_shared<relay::TcpAdmission>();
        relay::Server gen1;
        gen1.enable_single_acceptor_handoff_for_test(true);
        if (!gen1.set_proxy_request("module:socks5")) std::abort();
        auto port1 = gen1.stage_tcp(admission, 1, 0, relay::Inbound::request, 4, false, {});
        require(port1.has_value() && *port1 != 0 && admission->publish(1), "handoff stage gen1");

        auto run_batch = [&](std::uint16_t port, std::string user, std::string pass) {
            io::io_context ctx; std::atomic<std::size_t> done{0}, ok{0};
            for (int i = 0; i < 8; ++i)
                capy::run_async(ctx.get_executor(),
                    [&](bool res) noexcept { if (res) ++ok; if (++done == 8) ctx.stop(); },
                    [&](std::exception_ptr) noexcept { if (++done == 8) ctx.stop(); })(
                    socks5_echo_once(ctx, port, echo.port, "reload-msg", user, pass));
            (void)ctx.run();
            require(ok.load() == 8, "stage batch echo");
        };
        run_batch(*port1, {}, {});

        relay::Server gen2;
        gen2.enable_single_acceptor_handoff_for_test(true);
        require(gen2.set_listener_credentials("alice", "secret").has_value(), "gen2 credentials");
        if (!gen2.set_proxy_request("module:socks5")) std::abort();
        auto port2 = gen2.stage_tcp(admission, 2, *port1, relay::Inbound::request, 4, false, {}, &gen1);
        require(port2.has_value() && *port2 == *port1 && admission->publish(2), "handoff stage gen2 reuse single fd");
        gen1.begin_drain();
        run_batch(*port2, "alice", "secret");
        auto counts2 = gen2.worker_session_counts_for_test();
        require(counts2.size() == 4 && std::ranges::all_of(counts2, [](auto n) { return n == 2; }), "gen2 all 4 workers active");
        for (int i = 0; i < 100 && !gen1.drained(); ++i) std::this_thread::sleep_for(10ms);
        require(gen1.drained(), "gen1 drained after handoff reload");
        gen1.stop(); gen2.stop();
        std::println("  [tcp-handoff-reload] 4-worker single-acceptor stage_tcp gen1->gen2 hot-reload PASSED");
    }

    auto test_tcp_handoff_drain_and_fd_leaks() -> void {
        (void)dns::system_local_snapshots();
        auto const fds_before = count_open_fds();
        for (int mode = 0; mode < 2; ++mode) {
            relay::Server server;
            require(server.enable_traffic_stats(64), "drain traffic stats");
            server.enable_single_acceptor_handoff_for_test(true);
            if (!server.set_proxy_request("module:socks5")) std::abort();
            auto port = server.start(0, relay::Inbound::request, 4);
            require(port.has_value() && *port != 0, "drain start");
            std::atomic_bool stop_hammer{false};
            std::thread hammer([&, p = *port] {
                io::io_context hctx;
                auto run = [&]() -> capy::task<> {
                    for (int i = 0; i < 64 && !stop_hammer.load(std::memory_order_acquire); ++i) {
                        io::tcp_socket s(hctx);
                        if (auto [ce] = co_await s.connect({io::ipv4_address::loopback(), p}); !ce) {
                            std::array<std::uint8_t, 3> g{5, 1, 0};
                            (void)co_await s.write_some(capy::const_buffer(g.data(), g.size()));
                        }
                        s.close();
                    }
                };
                capy::run_async(hctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(run());
                (void)hctx.run();
            });
            std::this_thread::sleep_for(5ms);
            if (mode == 0) {
                server.begin_drain(); stop_hammer.store(true, std::memory_order_release); hammer.join();
                for (int i = 0; i < 150 && !server.drained(); ++i) std::this_thread::sleep_for(10ms);
                require(server.drained(), "handoff graceful drain completed");
                server.stop();
            } else {
                server.stop(); stop_hammer.store(true, std::memory_order_release); hammer.join();
            }
        }
        auto const fds_after = count_open_fds();
        require(fds_after == fds_before, "zero fd leaks across handoff drain & mid-flight stop");
        std::println("  [tcp-handoff-drain] mid-flight drain + abrupt stop zero fd leak ({} -> {}) PASSED", fds_before, fds_after);
    }

#if !defined(_WIN32) && defined(NEXUS_ENABLE_TUIC) && defined(NEXUS_ENABLE_HY2)
    struct QuicFixture {
        std::filesystem::path dir; std::string cert_file, key_file, uuid_file, pass_file;
        QuicFixture() {
            dir = std::filesystem::temp_directory_path() / ("nexus-mw-handoff-" + std::to_string(Clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(dir);
            cert_file = (dir / "cert.pem").string(); key_file = (dir / "key.pem").string();
            uuid_file = (dir / "uuid.txt").string(); pass_file = (dir / "pass.txt").string();
            auto cmd = std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
                "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
                key_file, cert_file);
            require(std::system(cmd.c_str()) == 0, "quic cert gen");
            std::ofstream(uuid_file) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
            std::ofstream(pass_file) << "handoff-quic-pass\n";
            auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
            for (auto const& f : {key_file, uuid_file, pass_file})
                std::filesystem::permissions(f, priv, std::filesystem::perm_options::replace);
        }
        ~QuicFixture() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        auto credential() const -> tls::ServerCredential {
            auto rd = [](std::string const& p) { std::ifstream f(p, std::ios::binary); return std::string(std::istreambuf_iterator<char>(f), {}); };
            auto c = rd(cert_file), k = rd(key_file);
            auto cred = tls::ServerCredential::create_file_contents(as_u8(c), as_u8(k));
            require(cred.has_value(), "quic cred"); return std::move(*cred);
        }
    };

    // A stream is registered before dialing, and send() only queues bytes
    // locally. Close by ID after both uploads reach the worker's target.
    auto wait_for_uploads(relay::Server& parent, relay::TrafficProtocol protocol, std::uint16_t port,
                          std::size_t bytes) -> capy::task<relay::TrafficSnapshot> {
        auto deadline = Clock::now() + 1s;
        for (;;) {
            auto snapshot = parent.traffic_snapshot();
            if (snapshot.active.size() == 2 && std::ranges::all_of(snapshot.active, [&](auto const& stream) {
                    return stream.protocol == protocol && stream.destination_port == port && stream.bytes.upload() == bytes;
                })) co_return std::move(snapshot);
            if (Clock::now() >= deadline) {
                require(false, std::format("expected two {}B uploads on port {}, saw {} active streams and {}B total",
                        bytes, port, snapshot.active.size(), snapshot.bytes.upload()));
            }
            (void)co_await io::delay(5ms);
        }
    }

    auto test_quic_child_traffic_registries(EchoTarget& echo, EchoTarget& stall) -> void {
        QuicFixture fx; auto cred = fx.credential();
#if defined(__linux__)
        constexpr unsigned kQuicWorkers = 4;
#else
        constexpr unsigned kQuicWorkers = 1;
#endif
        {
            relay::Server parent; require(parent.enable_traffic_stats(64), "tuic traffic stats");
            auto profile = qt::server_profile(cred,fx.uuid_file,fx.pass_file);
            qa::Host host(parent,*profile);
            auto bound = host.start({io::ipv4_address::loopback(), 0}, kQuicWorkers); require(bound.has_value(), "tuic start");
            auto prof = qt::client_profile(fx.cert_file,fx.uuid_file,fx.pass_file,tls::Fingerprint::chrome);
            require(prof.has_value(), "tuic prof");
            io::io_context ctx; qa::Client client(ctx, **prof);
            require(qt::start(client,{io::ipv4_address::loopback(), *bound}).has_value(), "tuic client start");
            std::uint64_t up_before = 0, down_before = 0; bool ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                require(co_await client.ready(Clock::now() + 8s), "tuic ready");
                auto ch_echo = qt::tcp(client,qt::loopback(echo.port));
                require(ch_echo.has_value(), "tuic echo open");
                std::string msg(2048, 'T');
                require(co_await (*ch_echo)->send(as_u8(msg)) && co_await (*ch_echo)->close_output(), "tuic echo send");
                std::string rx; std::array<std::uint8_t, 512> b{};
                for (;;) { auto n = co_await (*ch_echo)->read(b); require(n.has_value(), "tuic echo read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
                require(rx == msg, "tuic echo match");
                for (int i = 0; i < 60 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(15ms);
                auto ch1 = qt::tcp(client,qt::loopback(stall.port));
                auto ch2 = qt::tcp(client,qt::loopback(stall.port));
                constexpr std::string_view first = "hold-1", second = "hold-2";
                static_assert(first.size() == second.size());
                require(ch1 && ch2 && co_await (*ch1)->send(as_u8(first)) && co_await (*ch2)->send(as_u8(second)), "tuic hold");
                auto snap = co_await wait_for_uploads(parent,relay::TrafficProtocol::plugin,stall.port,first.size());
                require(parent.request_traffic_close(snap.active[0].id) == relay::TrafficCloseRequest::queued, "tuic close id");
                for (int i = 0; i < 60 && parent.traffic_snapshot().active.size() >= 2; ++i) (void)co_await io::delay(20ms);
                require(parent.traffic_snapshot().active.size() == 1, "tuic close id closed first stream");
                require(parent.close_group_sessions("", std::size_t{0}) == 1, "tuic close_group_sessions closed second stream");
                for (int i = 0; i < 60 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(20ms);
                auto done_snap = parent.traffic_snapshot();
                up_before = done_snap.bytes.upload(); down_before = done_snap.bytes.download();
                ok = done_snap.active.empty() && up_before == msg.size() + first.size() + second.size() &&
                     down_before == msg.size();
                co_return capy::results<>{};
            };
            auto run_pair = [](qa::Client& c, capy::task<capy::results<>> t) -> capy::task<> { (void)co_await capy::when_all(c.run(), std::move(t)); };
            capy::run_async(ctx.get_executor())(run_pair(client, ops()));
            ctx.run(); host.stop();
            auto post_stop = parent.traffic_snapshot();
            require(ok && host.healthy() && post_stop.active.empty() &&
                post_stop.bytes.upload() == up_before && post_stop.bytes.download() == down_before,
                "tuic multi-worker child TrafficRegistry detach_child fold");
        }
        {
            relay::Server parent; require(parent.enable_traffic_stats(64), "hy2 traffic stats");
            auto profile = qt::server_profile(cred,{},fx.pass_file);
            qa::Host host(parent,*profile);
            auto bound = host.start({io::ipv4_address::loopback(),0}, kQuicWorkers); require(bound.has_value(), "hy2 start");
            auto prof = qt::client_profile(fx.cert_file,{},fx.pass_file); require(prof.has_value(), "hy2 prof");
            io::io_context ctx; qa::Client client(ctx, **prof);
            require(qt::start(client,{io::ipv4_address::loopback(), *bound}).has_value(), "hy2 client start");
            std::uint64_t up_before = 0; bool ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                require(co_await client.ready(Clock::now() + 8s), "hy2 ready");
                auto s1 = qt::tcp(client,qt::loopback(stall.port));
                auto s2 = qt::tcp(client,qt::loopback(stall.port));
                require(s1 && s2 && co_await (*s1)->ready() && co_await (*s2)->ready(), "hy2 open 2 streams");
                constexpr std::string_view first = "hy2-stream-one", second = "hy2-stream-two";
                static_assert(first.size() == second.size());
                require(co_await (*s1)->send(as_u8(first)) && co_await (*s2)->send(as_u8(second)), "hy2 hold");
                auto snap = co_await wait_for_uploads(parent,relay::TrafficProtocol::plugin,stall.port,first.size());
                require(parent.request_traffic_close(snap.active[0].id) == relay::TrafficCloseRequest::queued, "hy2 close id");
                for (int i = 0; i < 60 && parent.traffic_snapshot().active.size() >= 2; ++i) (void)co_await io::delay(20ms);
                require(parent.traffic_snapshot().active.size() == 1, "hy2 close id closed first stream");
                require(parent.close_group_sessions("", std::size_t{0}) == 1, "hy2 close_group_sessions closed second stream");
                for (int i = 0; i < 60 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(20ms);
                auto done_snap = parent.traffic_snapshot(); up_before = done_snap.bytes.upload();
                ok = done_snap.active.empty() && up_before == first.size() + second.size();
                co_return capy::results<>{};
            };
            auto run_h = [](qa::Client& c, capy::task<capy::results<>> t) -> capy::task<> { (void)co_await capy::when_all(c.run(), std::move(t)); };
            capy::run_async(ctx.get_executor())(run_h(client, ops()));
            ctx.run(); host.stop();
            auto post_stop = parent.traffic_snapshot();
            require(ok && host.healthy() && post_stop.active.empty() && post_stop.bytes.upload() == up_before,
                "hy2 multi-worker child TrafficRegistry detach_child fold");
        }
        std::println("  [quic-child-traffic] {}-worker TUIC & Hysteria2 child TrafficRegistry + group close + fold PASSED", kQuicWorkers);
    }
#endif
}

int main() {
    EchoTarget echo(false), stall(true);
    test_tcp_handoff_120_concurrent(echo, stall);
    test_tcp_handoff_quota_and_shedding(stall);
    test_tcp_handoff_stage_reload(echo);
    test_tcp_handoff_drain_and_fd_leaks();
#if !defined(_WIN32) && defined(NEXUS_ENABLE_TUIC) && defined(NEXUS_ENABLE_HY2)
    test_quic_child_traffic_registries(echo, stall);
#endif
    std::println("multi_worker_handoff_unit: ALL PASSED");
    return 0;
}
