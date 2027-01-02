#include "../include/nexus/protocol_quic_profile.h"
// Regression tests for Wave 3 Core audit findings:
// - TUIC pre-authentication limits (window, byte/stream limits, unauth conn cap, auth_timeout)
// - Linux 4-worker TUIC SO_ATTACH_REUSEPORT_CBPF CID steering across NAT source-port migration
// - Multi-worker TUIC & Hysteria2 TrafficRegistry visibility and close-by-ID
// - Non-throwing compact_reload_identity_equals
#if !defined(_WIN32)
#include "support/quic_audit_fixtures.hpp"
#endif

import std;
import tls.schedule;
import plugin.tuic.wire;
import plugin.tuic.profile;
import config;
import relay.quic_application_profile;
import relay.quic_application_gateway;
import relay.quic_application_routes;
import relay.quic_application_stream;
import relay.quic_application_client;
import relay.quic_application_channel;
import relay.quic_application_host;
import capy;
import corosio;
import crypto;
import cli.proxy_log;
import ngtcp2;
import platform.socket_options;
import relay;
import tls.fingerprint;
import tls.server_credential;

#include "support/quic_application_fixture.hpp"
#include "support/tuic_port.hpp"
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

    auto run_tuic_pair(qa::Client& client, capy::task<capy::results<>> ops) -> capy::task<> { (void)co_await capy::when_all(client.run(), std::move(ops)); }

    auto test_tuic_preauth_hardening(Fixture const& fx, TcpServer& tcp_echo) -> void {
        auto cred = fx.credential();
        auto profile = qt::server_profile(cred,fx.uuid_file,fx.pass_file);
        auto& binding = *profile->binding;
        auto params = binding.parameters();
        constexpr auto limits = tuic_plugin::initial;
        require(params && params->initial_max_data == limits.data &&
            params->initial_max_streams_bidi == limits.bidi_streams &&
            params->initial_max_streams_uni == limits.uni_streams &&
            params->initial_max_stream_data_bidi_remote == limits.bidi_bytes &&
            params->initial_max_stream_data_uni == limits.uni_bytes,"TUIC pre-authentication transport limits");

        auto settings = binding.settings;
        auto cap = settings.unauthenticated_limit;
        require(cap && qa::connection_slot_available(settings,cap,cap - 1) &&
               !qa::connection_slot_available(settings,cap,cap),"pending authentication cap");
        settings.max_sessions = cap + 4;
        require(!qa::connection_slot_available(settings,cap + 4,0) &&
                qa::connection_slot_available(settings,cap + 3,0),"active connection cap");

        tuic_test::Port pending(binding);
        require(!pending.signal(),"TUIC server handshake");
        auto expiry = pending.app.expiry(pending.connection);
        require(expiry == pending.now + 5'000'000'000ULL,"authentication deadline");
        pending.now = expiry - 1;
        require(!pending.signal(NX_QUIC_TIMEOUT),"pre-authentication deadline remains open");
        pending.now = expiry;
        require(pending.signal(NX_QUIC_TIMEOUT) == NX_QUIC_ERROR && !pending.published,
                "unpublished connection expires precisely at deadline");
        tuic_test::Port bounded(binding);
        require(!bounded.signal(),"bounded connection handshake");
        nx_quic_stream request{0,nullptr};
        std::vector<std::uint8_t> bytes{5,1,1,127,0,0,1,0,80};
        bytes.resize(limits.data);
        require(!bounded.data(request,bytes,0) && bounded.held == 1 && bounded.credit == 9,
                "pre-auth TCP prefix and held payload");
        require(bounded.data(request,std::span(bytes).first(1),0,bytes.size()) == NX_QUIC_ERROR &&
                !bounded.published, "pre-auth byte budget exhausted");
        (void)bounded.event(request,NX_QUIC_STREAM_DESTROY);
        tuic_test::Port reset(binding);
        nx_quic_stream stream{2,nullptr};
        require(!reset.signal() && reset.event(stream,NX_QUIC_STREAM_RESET,1) == NX_QUIC_ERROR &&
                !reset.published, "reset with undelivered final offset rejected");
        // The real host expands both the stream and connection windows after admission.
        auto prof = qt::client_profile(fx.cert_file,fx.uuid_file,fx.pass_file,tls::Fingerprint::chrome);
        require(prof.has_value(),"TUIC client profile");
        relay::Server parent;
        qa::Host host(parent,*profile);
        auto bound = host.start({io::ipv4_address::loopback(), 0}, 1); require(bound.has_value(), "post-auth tuic start");
        io::io_context cctx; qa::Client client(cctx, **prof);
        require(qt::start(client,{io::ipv4_address::loopback(), *bound}).has_value(), "post-auth client start");
        bool post_auth_ok = false;
        auto ops = [&]() -> capy::task<capy::results<>> {
            qt::Finish fin{client};
            require(co_await client.ready(Clock::now() + std::chrono::seconds(8)), "post-auth ready");
            auto dst = qt::loopback(tcp_echo.port);
            auto ch0 = qt::tcp(client,dst); require(ch0.has_value(), "post-auth stream 0");
            std::string big(65536, 'Z');
            require(co_await (*ch0)->send(as_u8(big)) && co_await (*ch0)->close_output(), "post-auth 64K send");
            std::string rx; std::array<std::uint8_t, 4096> b{};
            for (;;) { auto n = co_await (*ch0)->read(b); require(n.has_value(), "post-auth 64K read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
            require(rx == big, "post-auth 64K echo exact");
            // After auth + 1 RTT, server MAX_STREAMS_BIDI expansion allows >= 8 concurrent bidi streams.
            std::vector<std::unique_ptr<qa::Client::Channel>> chs;
            for (int i = 0; i < 8; ++i) { auto ch = qt::tcp(client,dst); require(ch.has_value(), "post-auth >4 bidi"); chs.push_back(std::move(*ch)); }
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
        std::println("  [tuic-preauth] params + byte and pending connection limits + auth timeout + post-auth 64K/8-streams PASSED");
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

        auto cred = fx.credential(); relay::Server parent;
        auto profile = qt::server_profile(cred,fx.uuid_file,fx.pass_file);
        qa::Host host(parent,*profile);
        require(!host.start({io::ipv4_address::loopback(), 0}, 257).has_value(), "workers > 256 rejected");
        require(!host.queue_outbound_probe(std::make_shared<relay::OutboundProbe>()), "probe rejected when stopped");
        auto bound = host.start({io::ipv4_address::loopback(), 0}, 4); require(bound.has_value() && *bound != 0, "4-worker TUIC start");
        NatRebindProxy nat(*bound); io::io_context ctx;
        auto prof = qt::client_profile(fx.cert_file,fx.uuid_file,fx.pass_file,tls::Fingerprint::chrome);
        require(prof.has_value(), "nat prof");
        qa::Client client(ctx, **prof);
        require(qt::start(client,{io::ipv4_address::loopback(), nat.front_port}).has_value(), "nat client start");
        bool ok = false;
        auto ops = [&]() -> capy::task<capy::results<>> {
            qt::Finish fin{client};
            auto dl = Clock::now() + std::chrono::seconds(10); require(co_await client.ready(dl), "nat ready");
            auto flow = qt::udp(client); require(flow.has_value(),"NAT UDP flow");
            auto u_dst = qt::loopback(udp_echo.port);
            auto t_dst = qt::loopback(tcp_echo.port);
            for (int round = 0; round < 6; ++round) {
                if (round > 0) nat.trigger_rebind();
                std::string msg = "nat-rebind-" + std::to_string(round);
                require(co_await qt::send(client,*flow,u_dst,as_u8(msg),dl), "nat udp send");
                auto pkt = co_await qt::receive(client,*flow,dl); require(pkt && payload_sv(pkt->bytes) == msg, "nat udp echo");
                auto ch = qt::tcp(client,t_dst); require(ch.has_value(), "nat tcp open");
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
        // F3-M4: 4-worker Linux TUIC listener shares 0-RTT tickets across workers when loopback BPF hashes fresh DCIDs.
        {
            relay::Server parent0;
            auto profile0 = qt::server_profile(cred,fx.uuid_file,fx.pass_file,"zero-rtt-handshake #true");
            qa::Host host0(parent0,*profile0);
            auto b0 = host0.start({io::ipv4_address::loopback(), 0}, 4); require(b0.has_value() && *b0 != 0, "4-worker 0-RTT TUIC start");
            auto p0 = qt::client_profile(fx.cert_file,fx.uuid_file,fx.pass_file,tls::Fingerprint::native,"zero-rtt-handshake #true");
            require(p0.has_value(), "4-worker 0-RTT prof");
            for (int round = 0; round < 9; ++round) {
                qt::Signals events((*p0)->binding());
                io::io_context rctx; qa::Client cli(rctx, **p0);
                require(qt::start(cli,{io::ipv4_address::loopback(), *b0}).has_value(), "4-worker 0-RTT client start");
                bool round_ok = false;
                auto rops = [&]() -> capy::task<capy::results<>> {
                    qt::Finish fin{cli};
                    auto dl = Clock::now() + std::chrono::seconds(8); require(co_await cli.ready(dl), "4-worker 0-RTT ready");
                    if (round > 0) require(events.offered == 1, "4-worker 0-RTT offered");
                    auto ch = qt::tcp(cli,qt::loopback(tcp_echo.port)); require(ch.has_value(), "4-worker 0-RTT open");
                    std::string msg = "mw-0rtt-" + std::to_string(round);
                    require(co_await (*ch)->send(as_u8(msg)) && co_await (*ch)->close_output(), "4-worker 0-RTT send");
                    std::array<std::uint8_t, 64> b{}; std::string rx;
                    for (;;) { auto n = co_await (*ch)->read(b); require(n.has_value(), "4-worker 0-RTT read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(b.data()), *n); }
                    (void)co_await io::delay(std::chrono::milliseconds(50));
                    round_ok = (rx == msg) && cli.application().authenticated() && (round == 0 || events.accepted == 1);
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

        auto cred = fx.credential();
        {
            relay::Server parent; require(parent.enable_traffic_stats(64), "tuic enable traffic stats");
            auto profile = qt::server_profile(cred,fx.uuid_file,fx.pass_file);
            qa::Host host(parent,*profile);
#if defined(__linux__)
            constexpr unsigned kTuicWorkers = 4;
#else
            constexpr unsigned kTuicWorkers = 1;
#endif
            auto bound = host.start({io::ipv4_address::loopback(), 0}, kTuicWorkers); require(bound.has_value(), "tuic mw traffic start");
            auto prof = qt::client_profile(fx.cert_file,fx.uuid_file,fx.pass_file,tls::Fingerprint::chrome);
            require(prof.has_value(), "tuic mw prof");
            io::io_context ctx; qa::Client client(ctx, **prof);
            require(qt::start(client,{io::ipv4_address::loopback(), *bound}).has_value(), "tuic mw client");
            bool closed_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                auto dl = Clock::now() + std::chrono::seconds(8); require(co_await client.ready(dl), "tuic mw ready");
                auto ch = qt::tcp(client,qt::loopback(tcp_stall.port));
                require(ch.has_value() && co_await (*ch)->send(as_u8("hold")), "tuic mw tcp send");
                auto flow = qt::udp(client);
                require(flow && co_await qt::send(client,*flow,qt::loopback(udp_echo.port),as_u8("udp-vis"),dl), "tuic mw udp send");
                require((co_await qt::receive(client,*flow,dl)).has_value(), "tuic mw udp echo");
                std::uint64_t tcp_id = 0, udp_id = 0;
                for (int i = 0; i < 40 && (!tcp_id || !udp_id); ++i) {
                    for (auto const& r : parent.traffic_snapshot().active) {
                        if (r.protocol == relay::TrafficProtocol::plugin) tcp_id = r.id;
                        if (r.protocol == relay::TrafficProtocol::plugin_udp) udp_id = r.id;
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
            relay::Server parent; require(parent.enable_traffic_stats(64), "hy2 enable traffic stats");
            auto profile = qt::server_profile(cred,{},fx.pass_file);
            qa::Host host(parent,*profile);
            auto bound = host.start({io::ipv4_address::loopback(),0}, 2); require(bound.has_value(), "hy2 2-worker start");
            auto cprof = qt::client_profile(fx.cert_file,{},fx.pass_file); require(cprof.has_value(), "hy2 cprof");
            io::io_context ctx; qa::Client client(ctx, **cprof);
            require(qt::start(client,{io::ipv4_address::loopback(), *bound}).has_value(), "hy2 client start");
            bool hy2_ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                require(co_await client.ready(Clock::now() + std::chrono::seconds(8)), "hy2 ready");
                auto s = qt::tcp(client,qt::loopback(tcp_stall.port));
                require(s && co_await (*s)->ready() && co_await (*s)->send(as_u8("hy2-hold")),"hy2 stream opened");
                std::uint64_t hy2_id = 0;
                for (int i = 0; i < 60 && !hy2_id; ++i) {
                    for (auto const& r : parent.traffic_snapshot().active)
                        if (r.protocol == relay::TrafficProtocol::plugin) hy2_id = r.id;
                    if (!hy2_id) (void)co_await io::delay(std::chrono::milliseconds(15));
                }
                require(hy2_id != 0, "2-worker Hysteria2 TCP visible in parent traffic_snapshot");
                require(parent.request_traffic_close(hy2_id) == relay::TrafficCloseRequest::queued, "close hy2 tcp");
                for (int i = 0; i < 60 && !parent.traffic_snapshot().active.empty(); ++i) (void)co_await io::delay(std::chrono::milliseconds(20));
                hy2_ok = parent.traffic_snapshot().active.empty(); co_return capy::results<>{};
            };
            auto run_h = [](qa::Client& c, capy::task<capy::results<>> t) -> capy::task<> { (void)co_await capy::when_all(c.run(), std::move(t)); };
            capy::run_async(ctx.get_executor())(run_h(client, ops()));
            ctx.run(); host.stop();
            require(hy2_ok && host.healthy(), "2-worker Hysteria2 TrafficRegistry visibility & close");
        }
        std::println("  [multiworker-traffic] 4-worker TUIC & 2-worker Hy2 TrafficRegistry visibility + close PASSED");
    }
#endif

    auto test_compact_reload_identity() -> void {
        static_assert(noexcept(cli::run_detail::compact_reload_identity_equals(std::string_view{}, std::string_view{})));
        std::string small = "short-identity", large(8192, 'k');
        require(cli::run_detail::compact_reload_identity_equals(small, cli::run_detail::compact_reload_identity(small)), "short id eq");
        require(!cli::run_detail::compact_reload_identity_equals("other", cli::run_detail::compact_reload_identity(small)), "short id neq");
        auto comp = cli::run_detail::compact_reload_identity(large);
        require(comp.size() == 33 && cli::run_detail::compact_reload_identity_equals(large, comp), "large id eq");
        large[4000] = 'x';
        require(!cli::run_detail::compact_reload_identity_equals(large, comp), "large id neq");
        platform::reclaim_thread_buffers();
        std::println("  [pass2-audit] noexcept reload identity PASSED");
    }
}

int main() {
    test_compact_reload_identity();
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
