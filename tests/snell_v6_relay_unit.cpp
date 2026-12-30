// Wave 4B-2 end-to-end loopback tests:
// 1. Snell v6 client <-> v6 server (TCP + UDP + reuse pool + default/unshaped/unsafe-raw + PSK validation)
// 2. Snell v6 multi-user (valid/invalid userkey) + replay rejection
// 3. Snell v4 client <-> v5 server with obfs_mode=tls + multi-user
// 4. Snell v6 over ShadowTLS v3 detour chain
import std;
import capy;
import corosio;
import config;
import crypto;
import relay;
import snell.record;
import snell.kdf;
import snell.cipher;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_client;
import tls.server_credential;
import tls.server_handshake_io;
import tls.corosio_server_handshake;

namespace io = ::corosio;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::println(std::cerr, "FAIL: {}", msg); std::exit(1); }
    }
    struct TempDir {
        fs::path path;
        ~TempDir() { if (!path.empty()) { std::error_code ec; fs::remove_all(path, ec); } }
    };
    auto make_temp_dir(std::string_view prefix) -> TempDir {
        auto dir = fs::temp_directory_path() / (std::string(prefix) + "-" + std::to_string(Clock::now().time_since_epoch().count()));
        fs::create_directories(dir);
        return TempDir{dir};
    }
    auto write_private(fs::path const& file, std::string_view content) -> void {
        { std::ofstream out(file, std::ios::binary | std::ios::trunc); require(bool(out), "open secret"); out.write(content.data(), static_cast<std::streamsize>(content.size())); }
        std::error_code ec; fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
        require(!ec, "chmod 0600");
    }
    auto make_cert(fs::path const& cert, fs::path const& key, std::string_view cn, std::string_view san) -> void {
        auto cmd = std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '{}' -out '{}' -subj '/CN={}' -addext 'subjectAltName={}' -days 1 >/dev/null 2>&1", key.string(), cert.string(), cn, san);
        require(std::system(cmd.c_str()) == 0, "openssl cert");
        std::error_code ec; fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
        require(!ec, "chmod key");
    }
    auto read_bytes(fs::path const& file) -> crypto::Bytes { std::ifstream f(file, std::ios::binary); return {std::istreambuf_iterator<char>(f), {}}; }
    auto now_ms() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count()); }

    auto open_tcp_listener(io::tcp_acceptor& acc) -> std::uint16_t {
        require(!acc.open(io::family::v4) && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(8), "tcp listen");
        return acc.local_endpoint().port();
    }
    auto open_udp_listener(io::udp_socket& udp) -> std::uint16_t {
        require(!udp.open(io::family::v4) && !udp.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "udp bind");
        return udp.local_endpoint().port();
    }
    auto write_all(io::tcp_socket& sock, std::span<std::uint8_t const> data, Clock::time_point dl) -> capy::task<bool> {
        for (std::size_t off = 0; off < data.size();) {
            auto [ec, n] = co_await io::timeout(sock.write_some(capy::const_buffer(data.data() + off, data.size() - off)), dl);
            if (ec || !n) co_return false;
            off += n;
        }
        co_return true;
    }
    auto read_exact(io::tcp_socket& sock, std::span<std::uint8_t> out, Clock::time_point dl) -> capy::task<bool> {
        for (std::size_t off = 0; off < out.size();) {
            auto [ec, n] = co_await io::timeout(sock.read_some(capy::mutable_buffer(out.data() + off, out.size() - off)), dl);
            if (ec || !n) co_return false;
            off += n;
        }
        co_return true;
    }
    auto socks5_handshake(io::tcp_socket& sock, std::uint16_t socks_port, std::uint8_t cmd, std::uint16_t dst_port,
                          std::array<std::uint8_t, 10>& resp, Clock::time_point dl) -> capy::task<bool> {
        if (sock.open(io::family::v4)) co_return false;
        auto [ce] = co_await io::timeout(sock.connect(io::endpoint(io::ipv4_address::loopback(), socks_port)), dl);
        if (ce) co_return false;
        std::array<std::uint8_t, 3> greet{5, 1, 0}; std::array<std::uint8_t, 2> gresp{};
        if (!co_await write_all(sock, greet, dl) || !co_await read_exact(sock, gresp, dl) || gresp[0] != 5 || gresp[1] != 0) co_return false;
        std::array<std::uint8_t, 10> req{5, cmd, 0, 1,
            static_cast<std::uint8_t>(cmd == 1 ? 127 : 0), 0, 0, static_cast<std::uint8_t>(cmd == 1 ? 1 : 0),
            static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port & 0xff)};
        if (!co_await write_all(sock, req, dl) || !co_await read_exact(sock, resp, dl) || resp[0] != 5 || resp[1] != 0) co_return false;
        co_return true;
    }
    auto socks5_tcp_echo(io::io_context& ctx, std::uint16_t socks_port, std::uint16_t dst_port,
                         std::string_view payload, std::string& reply_out) -> capy::task<bool> {
        auto dl = Clock::now() + 5s;
        io::tcp_socket sock(ctx); std::array<std::uint8_t, 10> resp{};
        if (!co_await socks5_handshake(sock, socks_port, 1, dst_port, resp, dl)) { sock.close(); co_return false; }
        if (!co_await write_all(sock, {reinterpret_cast<std::uint8_t const*>(payload.data()), payload.size()}, dl)) { sock.close(); co_return false; }
        (void)sock.shutdown(io::shutdown_send);
        reply_out.clear(); std::array<char, 2048> buf{};
        for (;;) {
            auto [re, n] = co_await io::timeout(sock.read_some(capy::mutable_buffer(buf.data(), buf.size())), dl);
            if (n) reply_out.append(buf.data(), n);
            if (re) { if (capy::is_eof(re)) break; sock.close(); co_return false; }
            if (!n) break;
        }
        sock.close();
        co_return true;
    }
    auto socks5_udp_echo(io::io_context& ctx, std::uint16_t socks_port, std::uint16_t dst_port,
                         std::string_view payload, std::string& reply_out) -> capy::task<bool> {
        auto dl = Clock::now() + 5s;
        io::tcp_socket ctrl(ctx); std::array<std::uint8_t, 10> resp{};
        if (!co_await socks5_handshake(ctrl, socks_port, 3, 0, resp, dl) || resp[3] != 1) { ctrl.close(); co_return false; }
        auto const relay_port = static_cast<std::uint16_t>((std::uint16_t(resp[8]) << 8) | resp[9]);
        io::udp_socket udp(ctx);
        if (udp.open(io::family::v4) || udp.bind(io::endpoint(io::ipv4_address::loopback(), 0))) { ctrl.close(); co_return false; }
        std::vector<std::uint8_t> dgram{0, 0, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port & 0xff)};
        dgram.insert(dgram.end(), payload.begin(), payload.end());
        auto [se, sn] = co_await io::timeout(udp.send_to(capy::const_buffer(dgram.data(), dgram.size()), io::endpoint(io::ipv4_address::loopback(), relay_port)), dl);
        if (se || sn != dgram.size()) { udp.close(); ctrl.close(); co_return false; }
        std::vector<std::uint8_t> rx(payload.size() + 256); io::endpoint from;
        auto [re, rn] = co_await io::timeout(udp.recv_from(capy::mutable_buffer(rx.data(), rx.size()), from), dl);
        udp.close(); ctrl.close();
        if (re || rn < 10 || rx[3] != 1) co_return false;
        reply_out.assign(reinterpret_cast<char const*>(rx.data() + 10), rn - 10);
        co_return true;
    }
    auto serve_tcp_echo(io::tcp_acceptor& acc, int count) -> capy::task<> {
        for (int i = 0; i < count; ++i) {
            auto [ec, peer] = co_await acc.accept();
            if (ec) break;
            std::array<char, 4096> buf{}; std::string received;
            for (;;) {
                auto [re, n] = co_await peer.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (n) received.append(buf.data(), n);
                if (re || !n) break;
            }
            for (std::size_t off = 0; off < received.size();) {
                auto [we, wn] = co_await peer.write_some(capy::const_buffer(received.data() + off, received.size() - off));
                if (we || !wn) break;
                off += wn;
            }
            (void)peer.shutdown(io::shutdown_send); peer.close();
        }
        acc.close();
    }
    auto serve_udp_echo(io::udp_socket& udp, int count) -> capy::task<> {
        std::vector<std::uint8_t> buf(65536);
        for (int i = 0; i < count; ++i) {
            io::endpoint peer;
            auto [re, n] = co_await udp.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer);
            if (re || !n) break;
            (void)co_await udp.send_to(capy::const_buffer(buf.data(), n), peer);
        }
        udp.close();
    }
    auto pump_one_way(io::tcp_socket& src, io::tcp_socket& dst) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> buf{};
        for (;;) {
            auto [re, n] = co_await src.read_some(capy::mutable_buffer(buf.data(), buf.size()));
            for (std::size_t off = 0; off < n;) {
                auto [we, wn] = co_await dst.write_some(capy::const_buffer(buf.data() + off, n - off));
                if (we || !wn) co_return capy::results<>{};
                off += wn;
            }
            if (re || !n) break;
        }
        (void)dst.shutdown(io::shutdown_send);
        co_return capy::results<>{};
    }
    auto serve_counting_forwarder(io::io_context& ctx, io::tcp_acceptor& acc, std::uint16_t dst_port, int& count) -> capy::task<> {
        for (;;) {
            auto [ec, client] = co_await acc.accept();
            if (ec) break;
            ++count;
            auto bridge = [dst_port, &ctx](io::tcp_socket c) -> capy::task<> {
                io::tcp_socket up(ctx);
                if (!up.open(io::family::v4)) {
                    auto [ce] = co_await up.connect(io::endpoint(io::ipv4_address::loopback(), dst_port));
                    if (!ce) (void)co_await capy::when_all(pump_one_way(c, up), pump_one_way(up, c));
                }
                c.close(); up.close();
            };
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(bridge(std::move(client)));
        }
    }
    auto drive_until(io::io_context& ctx, bool const& done, int max_ticks = 600) -> void {
        for (int i = 0; i < max_ticks && !done; ++i) (void)ctx.run_for(10ms);
        require(done, "async loopback test timed out");
    }

    auto test_v6_validation(TempDir const& tmp) -> void {
        auto short_psk = tmp.path / "short.psk", good_psk = tmp.path / "good.psk";
        write_private(short_psk, "0123456789a");
        write_private(good_psk, "snell-v6-valid-psk-123456");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto srv = relay::Server::create_shared(**shared); require(srv.has_value(), "server");
        auto reg = relay::create_snell_replay_registry();
        config::SnellOutbound o1{.host = "127.0.0.1", .psk_file = short_psk.string(), .port = 9999, .version = 6};
        config::SnellOutbound o2{.host = "127.0.0.1", .psk_file = good_psk.string(), .port = 9999, .version = 6, .obfs_mode = config::SnellObfsMode::tls};
        config::SnellInbound i1{.psk_file = short_psk.string(), .version = 6};
        config::SnellInbound i2{.psk_file = good_psk.string(), .version = 6, .obfs_mode = config::SnellObfsMode::tls};
        require(!(*srv)->add_snell(o1).has_value(), "v6 outbound rejects 11-byte PSK");
        require(!(*srv)->add_snell(o2).has_value(), "v6 outbound rejects tls obfs");
        require(!(*srv)->prepare_snell_inbound(i1, reg).has_value(), "v6 inbound rejects 11-byte PSK");
        require(!(*srv)->prepare_snell_inbound(i2, reg).has_value(), "v6 inbound rejects tls obfs");
    }

    auto test_v6_mode_loopback(TempDir const& tmp, config::SnellV6Mode mode, std::string_view label) -> void {
        auto psk = tmp.path / (std::string(label) + ".psk");
        write_private(psk, "snell-v6-mode-secret-key-0123456789");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "io_context");
        auto& ctx = **shared;
        io::tcp_acceptor tcp_echo(ctx), fwd_acc(ctx); io::udp_socket udp_echo(ctx);
        auto const tcp_port = open_tcp_listener(tcp_echo), fwd_port = open_tcp_listener(fwd_acc), udp_port = open_udp_listener(udp_echo);
        auto snell_srv = relay::Server::create_shared(ctx), cli_srv = relay::Server::create_shared(ctx);
        require(snell_srv && cli_srv, "create servers");

        config::SnellInbound in_cfg{.psk_file = psk.string(), .version = 6, .mode = mode, .replay_window_seconds = 60};
        require((*snell_srv)->prepare_snell_inbound(in_cfg, relay::create_snell_replay_registry()).has_value(), "prepare v6 inbound");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::snell, 1, false); require(snell_port.has_value(), "start v6 inbound");

        config::SnellOutbound out_cfg{.host = "127.0.0.1", .psk_file = psk.string(), .port = fwd_port, .version = 6, .mode = mode, .reuse = true};
        auto out_idx = (*cli_srv)->add_snell(out_cfg); require(out_idx.has_value() && *out_idx == 2, "add v6 outbound");
        require((*cli_srv)->set_routes({}, relay::RouteAction::vless).has_value(), "set routes");
        auto socks_port = (*cli_srv)->start(0, relay::Inbound::socks5, 1, false); require(socks_port.has_value(), "start socks5");

        int physical_conns = 0, tcp_accepts = 0; bool done = false;
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(tcp_echo, 3));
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
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(2); })(run());
        drive_until(ctx, done);
        fwd_acc.close(); (*cli_srv)->stop(); (*snell_srv)->stop();
        require(tcp_accepts == 1, std::format("v6 {} reuse pool reused 1 conn (got {})", label, tcp_accepts));
        std::println("  [PASS] Snell v6 mode={} TCP + reuse (3 streams / 1 conn) + UDP", label);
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

        config::SnellInbound in_cfg{.psk_file = psk.string(), .version = 6, .mode = config::SnellV6Mode::default_shaped,
            .users = {{"alice", alice_f.string()}, {"bob", bob_f.string()}}, .replay_window_seconds = 60};
        require((*snell_srv)->prepare_snell_inbound(in_cfg, relay::create_snell_replay_registry()).has_value(), "prepare v6 multi-user");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::snell, 1, false); require(snell_port.has_value(), "start v6 multi-user");

        auto setup = [&](relay::Server& s, fs::path const& uf) {
            config::SnellOutbound o{.host = "127.0.0.1", .psk_file = psk.string(), .port = *snell_port, .version = 6,
                .mode = config::SnellV6Mode::default_shaped, .user_file = uf.string()};
            require(s.add_snell(o).has_value() && s.set_routes({}, relay::RouteAction::vless).has_value(), "setup client");
            auto p = s.start(0, relay::Inbound::socks5, 1, false); require(p.has_value(), "start socks5");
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

            // Direct protocol check: invalid userkey rejected before 0x00 reply!
            {
                std::string_view bad_k = "mallory-invalid-key";
                auto bad_cred = snell::v6::ClientCredential::create(snell::Bytes(psk_str.begin(), psk_str.end()),
                    snell::v6::Mode::default_shaped, snell::Bytes(bad_k.begin(), bad_k.end()));
                require(bad_cred.has_value(), "v6 bad raw cred");
                snell::v6::ClientOwner bad_owner(std::move(*bad_cred));
                auto dl = Clock::now() + 3s; io::tcp_socket s(ctx); require(!s.open(io::family::v4), "open bad");
                auto [ce] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), *snell_port)), dl);
                require(!ce, "connect bad");
                require((co_await bad_owner.start(s, snell::Request{5, "127.0.0.1", tcp_port}, {}, dl)).has_value(), "send bad start");
                require(!(co_await bad_owner.reply(s, dl)).has_value(), "server rejected invalid userkey");
                s.close();
            }

            auto cred = snell::v6::ClientCredential::create(snell::Bytes(psk_str.begin(), psk_str.end()),
                snell::v6::Mode::default_shaped, snell::Bytes(alice_k.begin(), alice_k.end()));
            require(cred.has_value(), "v6 raw cred");
            snell::v6::ClientOwner raw_owner(std::move(*cred));
            std::array<std::uint8_t, snell::v6::salt_len> fixed_salt{};
            for (std::size_t i = 0; i < fixed_salt.size(); ++i) fixed_salt[i] = static_cast<std::uint8_t>(0x40 + i);
            auto try_salt = [&](bool expect_ok) -> capy::task<> {
                auto dl = Clock::now() + 3s; io::tcp_socket s(ctx); require(!s.open(io::family::v4), "open raw");
                auto [ce] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), *snell_port)), dl);
                require(!ce, "connect raw");
                auto w = co_await raw_owner.start_with_salt(s, snell::Request{5, "127.0.0.1", tcp_port}, {}, fixed_salt, dl);
                require(w.has_value(), "send raw start");
                auto rep = co_await raw_owner.reply(s, dl);
                require(rep.has_value() == expect_ok, expect_ok ? "first salt accepted" : "replayed salt rejected");
                s.close();
            };
            co_await try_salt(true);
            co_await try_salt(false);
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

        config::SnellInbound in_cfg{.psk_file = psk.string(), .version = 5, .obfs_mode = config::SnellObfsMode::tls,
            .users = {{"u1", u1.string()}, {"u2", u2.string()}}, .replay_window_seconds = 60};
        require((*snell_srv)->prepare_snell_inbound(in_cfg, relay::create_snell_replay_registry()).has_value(), "prepare v5 tls");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::snell, 1, false); require(snell_port.has_value(), "start v5 tls");

        auto setup_v4 = [&](relay::Server& s, fs::path const& uf, bool reuse) {
            config::SnellOutbound o{.host = "127.0.0.1", .psk_file = psk.string(), .port = *snell_port, .version = 4,
                .obfs_mode = config::SnellObfsMode::tls, .user_file = uf.string(), .reuse = reuse, .obfs_host = "cdn.example.com"};
            require(s.add_snell(o).has_value() && s.set_routes({}, relay::RouteAction::vless).has_value(), "setup v4 tls");
            auto p = s.start(0, relay::Inbound::socks5, 1, false); require(p.has_value(), "start v4 socks5");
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
        std::println("  [PASS] Snell v4 <-> v5 obfs_mode=tls + multi-user");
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
        config::SnellInbound in_cfg{.psk_file = snell_psk.string(), .version = 6, .mode = config::SnellV6Mode::default_shaped, .users = {{"alice", snell_user.string()}}};
        require((*snell_srv)->prepare_snell_inbound(in_cfg, relay::create_snell_replay_registry()).has_value(), "prepare detour snell v6");
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::snell, 1, false); require(snell_port.has_value(), "start detour snell v6");
        std::array<std::string, 1> pass_files{stls_pass.string()}, pass_names{"stls-user"};
        require((*stls_srv)->prepare_shadowtls_inbound("127.0.0.1", cover_port, "127.0.0.1", *snell_port, pass_files, pass_names, true).has_value(), "prepare stls");
        auto stls_port = (*stls_srv)->start(0, relay::Inbound::shadowtls, 1, false); require(stls_port.has_value(), "start stls");
        auto stls_idx = (*cli_srv)->add_shadowtls("127.0.0.1", *stls_port, stls_pass.string(), "stls.local", cert.string()); require(stls_idx.has_value(), "add stls outbound");
        config::SnellOutbound snell_out{.host = "127.0.0.1", .psk_file = snell_psk.string(), .port = *snell_port, .version = 6, .mode = config::SnellV6Mode::default_shaped, .user_file = snell_user.string(), .reuse = true};
        auto snell_idx = (*cli_srv)->add_snell(snell_out); require(snell_idx.has_value(), "add detour snell v6");
        std::array<relay::OutboundDetour, 1> detours{{{*snell_idx, *stls_idx}}};
        require((*cli_srv)->set_outbound_detours(detours).has_value() && (*cli_srv)->set_indexed_routes({}, *snell_idx).has_value(), "set detour route");
        auto socks_port = (*cli_srv)->start(0, relay::Inbound::socks5, 1, false); require(socks_port.has_value(), "start socks5");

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
        auto reg = relay::create_snell_replay_registry();
        auto s1 = relay::Server::create_shared(ctx), s2 = relay::Server::create_shared(ctx);
        auto v5a = relay::Server::create_shared(ctx), v5b = relay::Server::create_shared(ctx);
        require(s1 && s2 && v5a && v5b, "create shared-ping servers");
        config::SnellInbound v6c{.psk_file = psk_f.string(), .version = 6, .mode = config::SnellV6Mode::default_shaped, .replay_window_seconds = 60};
        config::SnellInbound v5c{.psk_file = psk_f.string(), .version = 5, .replay_window_seconds = 60};
        require((*s1)->prepare_snell_inbound(v6c, reg).has_value() && (*s2)->prepare_snell_inbound(v6c, reg).has_value(), "prep v6 ping pair");
        require((*v5a)->prepare_snell_inbound(v5c, reg).has_value() && (*v5b)->prepare_snell_inbound(v5c, reg).has_value(), "prep v5 ping pair");
        auto p6a = (*s1)->start(0, relay::Inbound::snell, 1, false), p6b = (*s2)->start(0, relay::Inbound::snell, 1, false);
        auto p5a = (*v5a)->start(0, relay::Inbound::snell, 1, false), p5b = (*v5b)->start(0, relay::Inbound::snell, 1, false);
        require(p6a && p6b && p5a && p5b, "start ping pair listeners");

        bool done = false;
        auto run = [&]() -> capy::task<> {
            auto cred = snell::v6::ClientCredential::create(snell::Bytes(psk_s.begin(), psk_s.end()), snell::v6::Mode::default_shaped);
            require(cred.has_value(), "v6 ping cred");
            snell::v6::ClientOwner own(std::move(*cred));
            std::array<std::uint8_t, snell::v6::salt_len> salt6{}; salt6.fill(0x5a);
            auto ping_v6 = [&](std::uint16_t port, bool expect_pong) -> capy::task<> {
                auto dl = Clock::now() + 3s; io::tcp_socket s(ctx); require(!s.open(io::family::v4), "open v6 ping");
                auto [ce] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), port)), dl); require(!ce, "conn v6 ping");
                require((co_await own.start_with_salt(s, snell::Request{0, {}, 0}, {}, salt6, dl)).has_value(), "send v6 ping");
                auto rdr = snell::v6::RecordReader::create(own.credential().mode(), own.credential().profile()); require(rdr.has_value(), "v6 rdr");
                auto rec = co_await snell::v6::receive_record(s, *rdr, own.credential().psk(), dl);
                require((rec.has_value() && rec->size() == 1 && (*rec)[0] == 0x01) == expect_pong, expect_pong ? "v6 ping #1 pong" : "v6 ping replay across listeners rejected");
                s.close();
            };
            co_await ping_v6(*p6a, true); co_await ping_v6(*p6b, false);
            std::array<std::uint8_t, 16> salt5{}; salt5.fill(0x7c);
            auto k5 = snell::Key::derive(snell::Bytes(psk_s.begin(), psk_s.end()), salt5);
            auto rq5 = snell::encode_request(snell::Request{0, {}, 0}, {}); require(k5 && rq5, "v5 ping req");
            snell::Record<snell::Cipher> w5{snell::Cipher(std::move(*k5))};
            auto fr5 = w5.encode(*rq5, snell::Bytes(32, 0)); require(fr5.has_value(), "v5 enc");
            snell::Bytes wire5(salt5.begin(), salt5.end()); wire5.insert(wire5.end(), fr5->begin(), fr5->end());
            auto ping_v5 = [&](std::uint16_t port, bool expect_pong) -> capy::task<> {
                auto dl = Clock::now() + 3s; io::tcp_socket s(ctx); require(!s.open(io::family::v4), "open v5 ping");
                auto [ce] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), port)), dl); require(!ce, "conn v5 ping");
                require(co_await write_all(s, wire5, dl), "send v5 ping");
                std::array<std::uint8_t, 64> rx{}; auto [re, n] = co_await io::timeout(s.read_some(capy::mutable_buffer(rx.data(), rx.size())), dl);
                require((!re && n > 0) == expect_pong, expect_pong ? "v5 ping #1 pong" : "v5 ping replay across listeners rejected");
                s.close();
            };
            co_await ping_v5(*p5a, true); co_await ping_v5(*p5b, false);
        };
        capy::run_async(ctx.get_executor(), [&] { done = true; }, [](std::exception_ptr) noexcept { std::exit(6); })(run());
        drive_until(ctx, done); (*s1)->stop(); (*s2)->stop(); (*v5a)->stop(); (*v5b)->stop();
        std::println("  [PASS] R2 M-13 Snell v5 & v6 shared ping replay cache across listeners");
    }
}

auto main() -> int {
    auto tmp = make_temp_dir("nexus-w4b2-snell-v6");
    test_v6_validation(tmp); test_v6_mode_loopback(tmp, config::SnellV6Mode::default_shaped, "default");
    test_v6_mode_loopback(tmp, config::SnellV6Mode::unshaped, "unshaped"); test_v6_mode_loopback(tmp, config::SnellV6Mode::unsafe_raw, "unsafe-raw");
    test_v6_multi_user_and_replay(tmp); test_v4_v5_tls_obfs_multi_user(tmp); test_v6_over_shadowtls_detour(tmp);
    test_shared_ping_replay_across_listeners(tmp);
    std::println("ALL WAVE 4B-2 SNELL V6 + TLS OBFS + SHADOWTLS DETOUR TESTS PASSED");
    return 0;
}
