// Snell plugin end-to-end loopback tests
// 1. Snell v6 client <-> v6 server (TCP + UDP + reuse pool + default/unshaped/unsafe-raw + PSK validation)
// 2. Snell v6 multi-user (valid/invalid userkey) + replay rejection
// 3. Snell v4 client <-> v5 server with obfs-mode=tls + multi-user
// 4. Snell v6 over ShadowTLS v3 detour chain
import std;
import capy;
import corosio;
import config;
import crypto;
import relay;
import platform.network_state;
import relay.plugin;
import relay.module_loader;
import relay.plugin_keys;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;
import tls.server_credential;
import tls.server_handshake_io;
import tls.corosio_server_handshake;

#include "snell_relay_fixture.hpp"

namespace {
    auto test_v6_validation(TempDir const& tmp) -> void {
        auto short_psk = tmp.path / "short.psk", good_psk = tmp.path / "good.psk";
        write_private(short_psk, "0123456789a");
        write_private(good_psk, "snell-v6-valid-psk-123456");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto srv = relay::Server::create_shared(**shared); require(srv.has_value(), "server");
        auto bad_psk = spec(short_psk, 6);
        auto bad_mode = spec(good_psk, 6, R"(obfs-mode "tls";)");
        require(!(*srv)->add_tcp_proxy(proxy(9999, bad_psk)), "v6 outbound rejects 11-byte PSK");
        require(!(*srv)->add_tcp_proxy(proxy(9999, bad_mode)), "v6 outbound rejects tls obfs");
        require(!(*srv)->set_plugin(bad_psk), "v6 inbound rejects 11-byte PSK");
        require(!(*srv)->set_plugin(bad_mode), "v6 inbound rejects tls obfs");
    }

    auto test_v6_mode_loopback(TempDir const& tmp, std::string_view label) -> void {
        auto psk = tmp.path / (std::string(label) + ".psk");
        write_private(psk, "snell-v6-mode-secret-key-0123456789");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto& ctx = **shared;
        io::tcp_acceptor tcp_echo(ctx), fwd_acc(ctx); io::udp_socket udp_echo(ctx);
        auto const tcp_port = open_tcp_listener(tcp_echo), fwd_port = open_tcp_listener(fwd_acc), udp_port = open_udp_listener(udp_echo);
        auto snell_srv = relay::Server::create_shared(ctx), cli_srv = relay::Server::create_shared(ctx);
        require(snell_srv && cli_srv, "create servers");

        auto mode = std::format(R"(mode "{}";)", label);
        auto in_cfg = spec(psk, 6, mode);
        require((*snell_srv)->set_plugin(in_cfg).has_value(), "prepare v6 inbound");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::plugin, 1, false);
        require(snell_port.has_value(), "start v6 inbound");
        configure(**cli_srv, proxy(fwd_port, spec(psk, 6, mode + " reuse #true;")));
        if (!(*cli_srv)->set_proxy_request("module:socks5")) std::abort();
        auto socks_port = (*cli_srv)->start(0, relay::Inbound::request, 1, false); require(socks_port.has_value(), "start socks5");

        int physical_conns = 0, tcp_accepts = 0; bool done = false;
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(tcp_echo, label == "default" ? 28 : 4));
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_udp_echo(udp_echo, 2));
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_counting_forwarder(ctx, fwd_acc, *snell_port, physical_conns));
        auto run = [&]() -> capy::task<> {
            for (int i = 0; i < 3; ++i) {
                std::string msg = std::format("v6-{}-tcp-{}", label, i), got;
                require(co_await socks5_tcp_echo(ctx, *socks_port, tcp_port, msg, got) && got == msg, "v6 TCP echo");
            }
            tcp_accepts = physical_conns;
            std::string got_u1, got_u2, u1 = std::format("v6-{}-udp", label), u2(4200, 'U');
            require(co_await socks5_udp_echo(ctx, *socks_port, udp_port, u1, got_u1) && got_u1 == u1, "v6 UDP small");
            require(co_await socks5_udp_echo(ctx, *socks_port, udp_port, u2, got_u2) && got_u2 == u2, "v6 UDP 4200B");
            require(physical_conns == tcp_accepts + 2, "UDP associations each use a fresh carrier");
            std::string after;
            require(co_await socks5_tcp_echo(ctx, *socks_port, tcp_port, "after-udp", after) && after == "after-udp",
                    "TCP remains usable after UDP");
            require(physical_conns == tcp_accepts + 2, "UDP did not consume the parked TCP connection");
            if (label == "default") {
                co_await concurrent_streams(ctx, **cli_srv, *socks_port, tcp_port, false);
                require(physical_conns == 13, "eleven concurrent TCP carriers and two UDP associations");
                co_await concurrent_streams(ctx, **cli_srv, *socks_port, tcp_port, true);
                require(physical_conns == 14, "ten cached carriers plus one overflow");
                require(co_await socks5_tcp_echo(ctx, *socks_port, tcp_port, "new", after) && after == "new" &&
                        physical_conns == 15, "drained old-generation streams cannot return to the cache");
                (*cli_srv)->request_memory_reclaim(1);
                (void)(*cli_srv)->prepare_poll();
                require(co_await socks5_tcp_echo(ctx, *socks_port, tcp_port, "fresh", after) && after == "fresh" &&
                        physical_conns == 16, "memory reclaim drops idle carriers");
            }
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(2); })(run());
        drive_until(ctx, done);
        fwd_acc.close(); (*cli_srv)->stop(); (*snell_srv)->stop();
        require(tcp_accepts == 1, std::format("v6 {} reuse pool reused 1 conn (got {})", label, tcp_accepts));
        std::println("  [PASS] Snell v6 mode={} TCP + reuse (4 streams / 1 conn) + UDP", label);
    }

    auto test_v6_multi_user_and_replay(TempDir const& tmp) -> void {
        auto psk = tmp.path / "mu.psk", alice_f = tmp.path / "alice.key", bob_f = tmp.path / "bob.key", bad_f = tmp.path / "mallory.key";
        std::string_view psk_str = "snell-v6-multiuser-psk-987654321", alice_k = "alice-secret-key-01";
        write_private(psk, psk_str); write_private(alice_f, alice_k); write_private(bob_f, "bob-secret-key-02"); write_private(bad_f, "mallory-invalid-key");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto& ctx = **shared;
        io::tcp_acceptor tcp_echo(ctx); auto const tcp_port = open_tcp_listener(tcp_echo);
        auto snell_srv = relay::Server::create_shared(ctx), cli_a = relay::Server::create_shared(ctx), cli_b = relay::Server::create_shared(ctx), cli_x = relay::Server::create_shared(ctx);
        require(snell_srv && cli_a && cli_b && cli_x, "create servers");

        auto users = std::format(R"(users {{ user "alice" user-file="{}"; user "bob" user-file="{}"; }})",
                                 alice_f.generic_string(), bob_f.generic_string());
        require((*snell_srv)->set_plugin(spec(psk, 6, users)).has_value(), "prepare v6 multi-user");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::plugin, 1, false);
        require(snell_port.has_value(), "start v6 multi-user");
        auto setup = [&](relay::Server& s, fs::path const& uf) {
            configure(s, proxy(*snell_port, spec(psk, 6, std::format(R"(user-file "{}";)", uf.generic_string()))));
            if (!s.set_proxy_request("module:socks5")) std::abort();
            auto p = s.start(0, relay::Inbound::request, 1, false); require(p.has_value(), "start socks5");
            return *p;
        };
        auto pa = setup(**cli_a, alice_f), pb = setup(**cli_b, bob_f), px = setup(**cli_x, bad_f);
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(tcp_echo, 3));

        bool done = false;
        auto run = [&]() -> capy::task<> {
            std::string got;
            require(co_await socks5_tcp_echo(ctx, pa, tcp_port, "hello-alice", got) && got == "hello-alice", "alice ok");
            require(co_await socks5_tcp_echo(ctx, pb, tcp_port, "hello-bob", got) && got == "hello-bob", "bob ok");
            bool bad_ok = co_await socks5_tcp_echo(ctx, px, tcp_port, "hello-bad", got);
            require(!bad_ok || got.empty(), "mallory rejected (zero bytes echoed)");

            snell_test::Source source(psk_str, "default");
            source.salt(snell::Salt{1, 2, 3});
            auto bad = snell_test::message(source, snell_test::raw_request(5, "mallory-invalid-key", "127.0.0.1", tcp_port));
            auto good = snell_test::message(source, snell_test::raw_request(5, alice_k, "127.0.0.1", tcp_port));
            co_await raw_response(ctx, *snell_port, source, bad, std::nullopt);
            co_await raw_response(ctx, *snell_port, source, good, 0);
            co_await raw_response(ctx, *snell_port, source, good, std::nullopt);
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(3); })(run());
        drive_until(ctx, done);
        (*cli_a)->stop(); (*cli_b)->stop(); (*cli_x)->stop(); (*snell_srv)->stop();
        std::println("  [PASS] Snell v6 multi-user + replay rejection");
    }

    auto test_v4_v5_tls_obfs_multi_user(TempDir const& tmp) -> void {
        auto psk = tmp.path / "v5tls.psk", u1 = tmp.path / "u1.key", u2 = tmp.path / "u2.key", ubad = tmp.path / "ubad.key";
        write_private(psk, "snell-v5-tls-obfs-psk"); write_private(u1, "v5-user-one"); write_private(u2, "v5-user-two"); write_private(ubad, "v5-user-wrong");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto& ctx = **shared;
        io::tcp_acceptor tcp_echo(ctx); io::udp_socket udp_echo(ctx);
        auto const tcp_port = open_tcp_listener(tcp_echo), udp_port = open_udp_listener(udp_echo);
        auto snell_srv = relay::Server::create_shared(ctx), c1 = relay::Server::create_shared(ctx), c2 = relay::Server::create_shared(ctx), cx = relay::Server::create_shared(ctx);
        require(snell_srv && c1 && c2 && cx, "create v5 servers");

        auto users = std::format(R"(obfs-mode "tls"; users {{ user "u1" user-file="{}"; user "u2" user-file="{}"; }})",
                                 u1.generic_string(), u2.generic_string());
        require((*snell_srv)->set_plugin(spec(psk, 5, users)).has_value(), "prepare v5 tls");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::plugin, 1, false);
        require(snell_port.has_value(), "start v5 tls");
        auto setup_v4 = [&](relay::Server& s, fs::path const& uf, bool reuse) {
            auto options = std::format(R"(user-file "{}"; reuse #{}; obfs-mode "tls"; obfs-host "cdn.example.com";)",
                                       uf.generic_string(), reuse);
            configure(s, proxy(*snell_port, spec(psk, 4, options)));
            if (!s.set_proxy_request("module:socks5")) std::abort();
            auto p = s.start(0, relay::Inbound::request, 1, false); require(p.has_value(), "start v4 socks5");
            return *p;
        };
        auto p1 = setup_v4(**c1, u1, true), p2 = setup_v4(**c2, u2, false), px = setup_v4(**cx, ubad, false);
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(tcp_echo, 3));
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_udp_echo(udp_echo, 1));

        bool done = false;
        auto run = [&]() -> capy::task<> {
            std::string got;
            require(co_await socks5_tcp_echo(ctx, p1, tcp_port, "v4-tls-u1-a", got) && got == "v4-tls-u1-a", "v4->v5 tls u1 tcp 1");
            require(co_await socks5_tcp_echo(ctx, p1, tcp_port, "v4-tls-u1-b", got) && got == "v4-tls-u1-b", "v4->v5 tls u1 reuse");
            require(co_await socks5_udp_echo(ctx, p1, udp_port, "v4-tls-u1-udp", got) && got == "v4-tls-u1-udp", "v4->v5 tls u1 udp");
            require(co_await socks5_tcp_echo(ctx, p2, tcp_port, "v4-tls-u2", got) && got == "v4-tls-u2", "v4->v5 tls u2 tcp");
            bool bad_ok = co_await socks5_tcp_echo(ctx, px, tcp_port, "v4-tls-bad", got);
            require(!bad_ok || got.empty(), "v4->v5 tls bad user rejected (zero bytes echoed)");
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(4); })(run());
        drive_until(ctx, done);
        (*c1)->stop(); (*c2)->stop(); (*cx)->stop(); (*snell_srv)->stop();
        std::println("  [PASS] Snell v4 <-> v5 obfs-mode=tls + multi-user");
    }

    auto test_v6_over_shadowtls_detour(TempDir const& tmp) -> void {
        auto cert = tmp.path / "stls.pem", key = tmp.path / "stls.key", stls_pass = tmp.path / "stls.pass";
        auto snell_psk = tmp.path / "snell_detour.psk", snell_user = tmp.path / "snell_detour.user";
        make_cert(cert, key, "stls.local", "DNS:stls.local");
        write_private(stls_pass, "shadowtls-v3-detour-secret");
        write_private(snell_psk, "snell-v6-over-shadowtls-psk-99");
        write_private(snell_user, "detour-alice-key");
        auto cb = read_bytes(cert); auto kb = read_bytes(key);
        auto cover_cred = tls::ServerCredential::create_file_contents(cb, kb); crypto::cleanse(kb); require(cover_cred.has_value(), "load cover cert");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context"); auto& ctx = **shared;
        io::tcp_acceptor cover_acc(ctx), tcp_echo(ctx);
        auto const cover_port = open_tcp_listener(cover_acc), echo_port = open_tcp_listener(tcp_echo);
        auto snell_srv = relay::Server::create_shared(ctx), stls_srv = relay::Server::create_shared(ctx), cli_srv = relay::Server::create_shared(ctx);
        require(snell_srv && stls_srv && cli_srv, "create detour servers");
        auto user = std::format(R"(users {{ user "alice" user-file="{}"; }})", snell_user.generic_string());
        require((*snell_srv)->set_plugin(spec(snell_psk, 6, user)).has_value(), "prepare detour snell v6");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::plugin, 1, false);
        require(snell_port.has_value(), "start detour snell v6");
        auto stls_in = std::format(R"(handshake host="127.0.0.1" port={}; target host="127.0.0.1" port={};
                                     authentication {{ user "stls-user" password-file="{}"; }})",
                                   cover_port, *snell_port, stls_pass.generic_string());
        require((*stls_srv)->set_plugin({.library = "module:shadowtls",
            .structured_options = config::PluginSpec::parse_options(stls_in).value()}).has_value(), "prepare stls");
        auto stls_port = (*stls_srv)->start(0, relay::Inbound::plugin, 1, false);
        require(stls_port.has_value(), "start stls");
        auto auth = std::format(R"(authentication {{ password-file "{}"; }})", stls_pass.generic_string());
        auto stls = proxy(*stls_port, {.library = "module:shadowtls",
            .structured_options = config::PluginSpec::parse_options(auth).value()});
        stls.udp = false;
        stls.tls.emplace();
        stls.tls->server_name = "stls.local";
        stls.tls->ca_file = cert.string();
        auto stls_idx = (*cli_srv)->add_tcp_proxy(stls);
        require(stls_idx.has_value(), "add stls outbound");
        auto snell_auth = std::format(R"(user-file "{}"; reuse #true;)", snell_user.generic_string());
        auto snell_out = proxy(*snell_port, spec(snell_psk, 6, snell_auth));
        auto snell_idx = (*cli_srv)->add_tcp_proxy(snell_out);
        require(snell_idx.has_value(), "add detour snell v6");
        std::array<relay::OutboundDetour, 1> detours{{{*snell_idx, *stls_idx}}};
        require((*cli_srv)->set_outbound_detours(detours).has_value() && (*cli_srv)->set_indexed_routes({}, *snell_idx).has_value(), "set detour route");
        if (!(*cli_srv)->set_proxy_request("module:socks5")) std::abort();
        auto socks_port = (*cli_srv)->start(0, relay::Inbound::request, 1, false); require(socks_port.has_value(), "start socks5");

        int cover_hits = 0;
        auto serve_cover = [&]() -> capy::task<> {
            auto [ec, sock] = co_await cover_acc.accept();
            if (!ec) {
                ++cover_hits;
                if (auto copy = cover_cred->clone()) {
                    if (auto hs = tls::ServerHandshakeIo::create(std::move(*copy), now_ms(), now_ms() + 5000)) {
                        if (co_await tls::detail::server_handshake(sock, *hs)) {
                            std::array<std::uint8_t, 64> hold{};
                            (void)co_await io::timeout(sock.read_some(capy::mutable_buffer(hold.data(), hold.size())), Clock::now() + 50ms);
                        }
                    }
                }
                sock.close();
            }
            cover_acc.close();
        };
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_cover());
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(tcp_echo, 2));

        bool done = false;
        auto run = [&]() -> capy::task<> {
            std::string got;
            require(co_await socks5_tcp_echo(ctx, *socks_port, echo_port, "snell-v6-over-stls-1", got) && got == "snell-v6-over-stls-1", "detour stream 1");
            require(co_await socks5_tcp_echo(ctx, *socks_port, echo_port, "snell-v6-over-stls-2", got) && got == "snell-v6-over-stls-2", "detour stream 2");
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(5); })(run());
        drive_until(ctx, done);
        (*cli_srv)->stop(); (*stls_srv)->stop(); (*snell_srv)->stop();
        require(cover_hits == 1, "ShadowTLS cover handshake executed once for reused layered Snell v6 pool");
        std::println("  [PASS] Snell v6 over ShadowTLS v3 detour chain");
    }

    auto test_shared_ping_replay_across_listeners(TempDir const& tmp) -> void {
        auto psk_f = tmp.path / "ping_shared.psk";
        std::string_view psk_s = "snell-shared-ping-replay-psk-0123";
        write_private(psk_f, psk_s);
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto& ctx = **shared;
        relay::plugin::ListenerResources reg;
        auto s1 = relay::Server::create_shared(ctx), s2 = relay::Server::create_shared(ctx);
        auto v5a = relay::Server::create_shared(ctx), v5b = relay::Server::create_shared(ctx);
        require(s1 && s2 && v5a && v5b, "create shared-ping servers");
        auto v6c = spec(psk_f, 6), v5c = spec(psk_f, 5);
        require((*s1)->set_plugin(v6c, &reg) && (*s2)->set_plugin(v6c, &reg), "prep v6 ping pair");
        require((*v5a)->set_plugin(v5c, &reg) && (*v5b)->set_plugin(v5c, &reg), "prep v5 ping pair");
        auto p6a = (*s1)->start(0, relay::Inbound::plugin, 1, false), p6b = (*s2)->start(0, relay::Inbound::plugin, 1, false);
        auto p5a = (*v5a)->start(0, relay::Inbound::plugin, 1, false), p5b = (*v5b)->start(0, relay::Inbound::plugin, 1, false);
        require(p6a && p6b && p5a && p5b, "start ping pair listeners");

        bool done = false;
        auto run = [&]() -> capy::task<> {
            snell_test::Source v6(psk_s, "default"), v5(psk_s, "none");
            auto ping = snell_test::raw_request(0);
            auto first = snell_test::message(v6, ping);
            auto second = snell_test::message(v5, ping);
            co_await raw_response(ctx, *p6a, v6, first, 1);
            co_await raw_response(ctx, *p6b, v6, first, std::nullopt);
            co_await raw_response(ctx, *p5a, v5, second, 1);
            co_await raw_response(ctx, *p5b, v5, second, std::nullopt);
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(6); })(run());
        drive_until(ctx, done); (*s1)->stop(); (*s2)->stop(); (*v5a)->stop(); (*v5b)->stop();
        std::println("  [PASS] R2 M-13 Snell v5 & v6 shared ping replay cache across listeners");
    }
}

auto main() -> int {
    auto tmp = make_temp_dir("nexus-w4b2-snell-v6");
    test_v6_validation(tmp);
    for (auto mode : {"default", "unshaped", "unsafe-raw"}) test_v6_mode_loopback(tmp, mode);
    test_v6_multi_user_and_replay(tmp); test_v4_v5_tls_obfs_multi_user(tmp); test_v6_over_shadowtls_detour(tmp);
    test_shared_ping_replay_across_listeners(tmp);
    std::println("Snell plugin loopback, TLS obfs and ShadowTLS detour passed");
    return 0;
}
