// Wave 4B/4C cross-worker CLI glue integration tests:
// (a) Snell v6 multi-user + v4/v5 TLS obfs configured via KDL -> outbound_config / proxy_listener live loopback.
// (b) EndpointKind::openvpn_server live startup, mTLS + IP forwarding, reload, drain/stop via openvpn_server_cli.
// (c) OpenVPN/OpenConnect live DNS lookup via VpnDnsRegistry bridge + collect_active_dns_context + Server DNS rules.
#include <cstdlib>
#include <unistd.h>
import std;
import capy;
import corosio;
import config;
import cli.dns_endpoint_transports;
import cli.dns_transports;
import cli.openvpn_server;
import cli.outbounds;
import cli.proxy_listener;
import cli.route_files;
import cli.vpn_dns_bridge;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import logging.cli;
import platform.ip_address;
import relay;
import relay.endpoints.vpn_dns_registry;
import relay.principal_limits;
#include "dns_edge_case_tests.hpp"

namespace {
    namespace io = ::corosio;
    namespace fs = std::filesystem;
    using namespace std::chrono_literals;

    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::println(std::cerr, "FAIL: {}", msg); std::exit(1); }
    }

    struct TempDir {
        fs::path path;
        TempDir() { path = fs::temp_directory_path() / std::format("nexus-w4c-glue-{}-{}", ::getpid(), std::chrono::steady_clock::now().time_since_epoch().count()); fs::create_directories(path); }
        ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
    };
    auto write_private(fs::path const& p, std::string_view content) -> void {
        std::ofstream out(p, std::ios::binary | std::ios::trunc); require(out.is_open(), "open temp file");
        out.write(content.data(), static_cast<std::streamsize>(content.size())); out.close();
        fs::permissions(p, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    }
    auto read_exact(io::tcp_socket& s, std::span<std::uint8_t> dst) -> capy::task<bool> {
        for (std::size_t off = 0; off < dst.size(); ) {
            auto [ec, n] = co_await io::timeout(s.read_some(capy::mutable_buffer(dst.data() + off, dst.size() - off)), std::chrono::steady_clock::now() + 5s);
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }
    auto write_all(io::tcp_socket& s, std::span<std::uint8_t const> src) -> capy::task<bool> {
        for (std::size_t off = 0; off < src.size(); ) {
            auto [ec, n] = co_await io::timeout(s.write_some(capy::const_buffer(src.data() + off, src.size() - off)), std::chrono::steady_clock::now() + 5s);
            if (ec || n == 0) co_return false;
            off += n;
        }
        co_return true;
    }
    auto open_tcp_listener(io::tcp_acceptor& acc) -> std::uint16_t {
        require(!acc.open() && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(), "tcp listen");
        return acc.local_endpoint().port();
    }
    auto serve_tcp_echo(io::tcp_acceptor& acc, int count) -> capy::task<> {
        for (int i = 0; i < count; ++i) {
            auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
            std::array<std::uint8_t, 4096> buf{};
            for (;;) { auto [rec, n] = co_await sock.read_some(capy::mutable_buffer(buf.data(), buf.size())); if (rec || n == 0 || !co_await write_all(sock, std::span(buf).first(n))) break; }
            sock.close();
        }
    }
    auto socks5_echo(io::io_context& ctx, std::uint16_t socks_port, std::string_view domain, std::uint16_t dst_port, std::string_view payload, std::string& got) -> capy::task<bool> {
        io::tcp_socket s(ctx); if (s.open()) co_return false;
        auto [cec] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), socks_port)), std::chrono::steady_clock::now() + 5s);
        if (cec) co_return false;
        std::array<std::uint8_t, 3> g{5, 1, 0}; std::array<std::uint8_t, 2> gr{};
        if (!co_await write_all(s, g) || !co_await read_exact(s, gr) || gr[0] != 5 || gr[1] != 0) co_return false;
        std::vector<std::uint8_t> req{5, 1, 0};
        if (domain.empty()) req.insert(req.end(), {1, 127, 0, 0, 1});
        else { req.push_back(3); req.push_back(static_cast<std::uint8_t>(domain.size())); req.insert(req.end(), domain.begin(), domain.end()); }
        req.push_back(static_cast<std::uint8_t>(dst_port >> 8)); req.push_back(static_cast<std::uint8_t>(dst_port & 0xff));
        std::array<std::uint8_t, 10> rep{};
        if (!co_await write_all(s, req) || !co_await read_exact(s, rep) || rep[1] != 0) co_return false;
        if (!co_await write_all(s, std::span(reinterpret_cast<std::uint8_t const*>(payload.data()), payload.size()))) co_return false;
        got.assign(payload.size(), '\0');
        co_return co_await read_exact(s, std::span(reinterpret_cast<std::uint8_t*>(got.data()), got.size()));
    }
    auto drive_until(io::io_context& ctx, std::atomic<bool> const& done, int max_ticks = 600) -> void {
        for (int i = 0; i < max_ticks && !done.load(std::memory_order_acquire); ++i) { ctx.restart(); (void)ctx.run_for(10ms); }
        require(done.load(std::memory_order_acquire), "async test timed out");
    }
    auto configure_kdl_listener(relay::Server& srv, config::Config const& cfg, std::shared_ptr<relay::SnellReplayRegistry>& replay, relay::PrincipalRegistry& principals) -> void {
        auto dns_tr = cli::prepare_dns_transports(cfg); require(dns_tr.has_value(), dns_tr ? "" : "prepare_dns_transports: " + dns_tr.error());
        cli::RouteFiles files{}; auto noop = [](std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>) {};
        auto ok = cli::run_detail::configure_listener(srv, cfg, cfg.inbounds[0], *dns_tr, files, replay, noop, principals);
        require(ok.has_value(), ok ? "" : "configure_listener: " + ok.error());
    }

    auto test_snell_kdl_cli_glue(TempDir const& tmp) -> void {
        auto psk = tmp.path / "snell.psk", alice = tmp.path / "alice.key", bob = tmp.path / "bob.key", mallory = tmp.path / "mallory.key";
        write_private(psk, "snell-w4c-cli-glue-psk-0123456789"); write_private(alice, "alice-user-secret-01");
        write_private(bob, "bob-user-secret-02"); write_private(mallory, "mallory-unauthorized");
        auto shared = relay::make_shared_io_context(); require(shared.has_value(), "snell io_context");
        auto& ctx = **shared; io::tcp_acceptor echo_acc(ctx); auto const echo_port = open_tcp_listener(echo_acc);
        std::shared_ptr<relay::SnellReplayRegistry> replay; relay::PrincipalRegistry principals;
        auto srv_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"server\"\ninbounds {{ inbound \"snell-v6-in\" type=\"snell\" {{ listen host=\"127.0.0.1\" port=18443; version 6; mode \"default\"; psk-file \"{}\"; "
            "users {{ user \"alice\" user-file=\"{}\"; user \"bob\" user-file=\"{}\"; }} }} }}\noutbounds {{ outbound \"direct\" type=\"direct\"; }}\nrouting {{ final \"direct\"; }}\n",
            psk.string(), alice.string(), bob.string()));
        require(srv_cfg.has_value(), srv_cfg ? "" : "parse snell v6 server kdl: " + srv_cfg.error());
        auto snell_srv = relay::Server::create_shared(ctx); require(snell_srv.has_value(), "create snell v6 srv");
        configure_kdl_listener(**snell_srv, *srv_cfg, replay, principals);
        auto snell_port = (*snell_srv)->start(0, relay::Inbound::snell, 1, false); require(snell_port.has_value(), "start snell v6 srv");
        auto make_v6_cli = [&](fs::path const& ufile) {
            auto c = config::parse_kdl(std::format(
                "schema-version 1\nrole \"client\"\ninbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
                "outbounds {{ outbound \"direct\" type=\"direct\"; outbound \"snell-v6\" type=\"snell\" {{ server host=\"127.0.0.1\" port={}; version 6; mode \"default\"; psk-file \"{}\"; user-file \"{}\"; reuse #true; }} }}\nrouting {{ final \"snell-v6\"; }}\n",
                *snell_port, psk.string(), ufile.string()));
            require(c.has_value(), c ? "" : "parse snell v6 cli kdl: " + c.error());
            auto s = relay::Server::create_shared(ctx); require(s.has_value(), "create snell v6 cli");
            configure_kdl_listener(**s, *c, replay, principals);
            auto sp = (*s)->start(0, relay::Inbound::socks5, 1, false); require(sp.has_value(), "start snell v6 cli");
            return std::pair{std::move(*s), *sp};
        };
        auto [cli_a, p_a] = make_v6_cli(alice); auto [cli_b, p_b] = make_v6_cli(bob); auto [cli_bad, p_bad] = make_v6_cli(mallory);
        std::atomic<bool> done{false};
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(echo_acc, 2));
        auto run_v6 = [&]() -> capy::task<> {
            std::string ga, gb, gbad;
            require(co_await socks5_echo(ctx, p_a, {}, echo_port, "snell-v6-alice", ga) && ga == "snell-v6-alice", "v6 alice");
            require(co_await socks5_echo(ctx, p_b, {}, echo_port, "snell-v6-bob", gb) && gb == "snell-v6-bob", "v6 bob");
            require(!(co_await socks5_echo(ctx, p_bad, {}, echo_port, "snell-v6-bad", gbad)), "v6 bad user rejected");
        };
        capy::run_async(ctx.get_executor(), [&] { done.store(true, std::memory_order_release); }, [](std::exception_ptr) noexcept { std::exit(2); })(run_v6());
        drive_until(ctx, done); cli_a->stop(); cli_b->stop(); cli_bad->stop(); (*snell_srv)->stop();

        auto tls_srv_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"server\"\ninbounds {{ inbound \"snell-tls-in\" type=\"snell\" {{ listen host=\"127.0.0.1\" port=18444; version 5; obfs-mode \"tls\"; psk-file \"{}\"; }} }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; }}\nrouting {{ final \"direct\"; }}\n", psk.string()));
        require(tls_srv_cfg.has_value(), tls_srv_cfg ? "" : "parse snell tls srv: " + tls_srv_cfg.error());
        auto tls_srv = relay::Server::create_shared(ctx); require(tls_srv.has_value(), "create snell tls srv");
        configure_kdl_listener(**tls_srv, *tls_srv_cfg, replay, principals);
        auto tls_port = (*tls_srv)->start(0, relay::Inbound::snell, 1, false); require(tls_port.has_value(), "start snell tls srv");
        auto tls_cli_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"client\"\ninbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; outbound \"snell-tls\" type=\"snell\" {{ server host=\"127.0.0.1\" port={}; version 4; obfs-mode \"tls\"; obfs-host \"cdn.example.com\"; psk-file \"{}\"; }} }}\nrouting {{ final \"snell-tls\"; }}\n", *tls_port, psk.string()));
        require(tls_cli_cfg.has_value(), tls_cli_cfg ? "" : "parse snell tls cli: " + tls_cli_cfg.error());
        auto tls_cli = relay::Server::create_shared(ctx); require(tls_cli.has_value(), "create snell tls cli");
        configure_kdl_listener(**tls_cli, *tls_cli_cfg, replay, principals);
        auto socks_tls = (*tls_cli)->start(0, relay::Inbound::socks5, 1, false); require(socks_tls.has_value(), "start snell tls cli");
        done.store(false, std::memory_order_release);
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(echo_acc, 1));
        auto run_tls = [&]() -> capy::task<> {
            std::string got; require(co_await socks5_echo(ctx, *socks_tls, {}, echo_port, "snell-tls-obfs-kdl", got) && got == "snell-tls-obfs-kdl", "Snell TLS obfs KDL echo");
        };
        capy::run_async(ctx.get_executor(), [&] { done.store(true, std::memory_order_release); }, [](std::exception_ptr) noexcept { std::exit(2); })(run_tls());
        drive_until(ctx, done); (*tls_cli)->stop(); (*tls_srv)->stop(); echo_acc.close();
        std::println("  [PASS] (a) Snell v6 multi-user + v4/v5 TLS obfs KDL -> outbound_config/proxy_listener loopback");
    }

    struct MockDnsResponder {
        io::io_context ctx; io::udp_socket sock; std::uint16_t port = 0;
        std::atomic<bool> stop{false}; std::atomic<int> query_count{0}; std::jthread thr;
        MockDnsResponder() : sock(ctx) { require(!sock.open() && !sock.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "bind mock dns"); port = sock.local_endpoint().port(); }
        ~MockDnsResponder() { shutdown(); }
        auto start() -> void { capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve()); thr = std::jthread([this] { (void)ctx.run(); }); }
        auto shutdown() -> void {
            if (stop.exchange(true, std::memory_order_acq_rel)) return;
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})([](io::udp_socket* s) -> capy::task<> { s->cancel(); co_return; }(&sock));
            if (thr.joinable()) thr.join();
            sock.close();
        }
        auto serve() -> capy::task<> {
            std::array<std::uint8_t, 1500> buf{};
            while (!stop.load(std::memory_order_acquire)) { io::endpoint peer{}; auto [ec, n] = co_await sock.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer); if (ec) break; query_count.fetch_add(1, std::memory_order_relaxed); }
        }
    };
    auto answer_tunneled_dns_v4(std::span<std::uint8_t const> pkt, std::map<std::string, std::array<std::uint8_t, 4>> const& records, cli::OpenVpnServerPacketHooks::ReplyFn const& reply) -> bool {
        if (pkt.size() < 28 || (pkt[0] >> 4u) != 4 || pkt[9] != 17) return false;
        std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
        if (ihl < 20 || pkt.size() < ihl + 8 || ((static_cast<std::uint16_t>(pkt[ihl + 2]) << 8u) | pkt[ihl + 3]) != 53) return false;
        auto q = dns::parse_query(pkt.subspan(ihl + 8)); if (!q) return false;
        auto name = q->question.name; while (name.ends_with('.')) name.pop_back();
        for (char& ch : name) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        auto wire = dns::make_query(q->id, q->question); if (!wire) return false;
        if (auto it = records.find(name); it != records.end()) {
            (*wire)[2] = 0x81; (*wire)[3] = 0x80;
            if (q->question.type == 1) { (*wire)[7] = 1; wire->insert(wire->end(), {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}); wire->insert(wire->end(), it->second.begin(), it->second.end()); }
        } else { (*wire)[2] = 0x81; (*wire)[3] = 0x83; }
        std::size_t total = 28u + wire->size(); std::vector<std::uint8_t> out(total, 0);
        out[0] = 0x45; out[2] = static_cast<std::uint8_t>(total >> 8u); out[3] = static_cast<std::uint8_t>(total & 0xffu); out[8] = 64; out[9] = 17;
        std::copy_n(pkt.begin() + 16, 4, out.begin() + 12); std::copy_n(pkt.begin() + 12, 4, out.begin() + 16);
        std::uint32_t sum = 0; for (std::size_t i = 0; i < 20; i += 2) sum += (static_cast<std::uint32_t>(out[i]) << 8u) | out[i + 1];
        while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
        std::uint16_t csum = static_cast<std::uint16_t>(~sum), ulen = static_cast<std::uint16_t>(8u + wire->size());
        out[10] = static_cast<std::uint8_t>(csum >> 8u); out[11] = static_cast<std::uint8_t>(csum & 0xffu);
        out[21] = 53; out[22] = pkt[ihl]; out[23] = pkt[ihl + 1]; out[24] = static_cast<std::uint8_t>(ulen >> 8u); out[25] = static_cast<std::uint8_t>(ulen & 0xffu);
        std::ranges::copy(*wire, out.begin() + 28); reply(out); return true;
    }
    struct DnsTestReply { std::uint16_t rcode = 0; std::vector<std::vector<std::uint8_t>> answers; };
    auto run_protected_dns(cli::DnsProtection const& prot, std::string_view qname, std::uint16_t qtype) -> std::optional<DnsTestReply> {
        require(prot != nullptr, "expected non-null DnsProtection");
        io::io_context ctx; dns::InputBudget budget(65536); std::stop_source stop;
        dns::QueryMessage q{0x4242, 0x0100, dns::Question{std::string(qname), qtype, 1}, std::nullopt};
        std::optional<DnsTestReply> out; std::atomic<bool> done{false};
        auto task = [&]() -> capy::task<> {
            if (auto rep = co_await (*prot)(ctx, io::endpoint(io::ipv4_address::loopback(), 53), q, q.id, std::chrono::steady_clock::now() + 3s, budget, stop.get_token())) {
                DnsTestReply reply{rep->rcode, {}};
                for (auto const& rec : rep->records) if (rec.section == dns::Section::answer && rec.data_offset + rec.data_length <= rep->wire.size()) {
                    auto rd = std::span(rep->wire).subspan(rec.data_offset, rec.data_length); reply.answers.emplace_back(rd.begin(), rd.end());
                }
                out.emplace(std::move(reply));
            }
        };
        capy::run_async(ctx.get_executor(), [&] { done.store(true, std::memory_order_release); }, [](std::exception_ptr) noexcept { std::exit(2); })(task());
        drive_until(ctx, done); return out;
    }
    auto generate_pki(fs::path const& dir, fs::path& ca_crt, fs::path& srv_crt, fs::path& srv_key, fs::path& cli_crt, fs::path& cli_key) -> void {
        fs::path ca_key = dir / "ca.key", srv_csr = dir / "srv.csr", srv_ext = dir / "srv.ext", cli_csr = dir / "cli.csr", cli_ext = dir / "cli.ext";
        ca_crt = dir / "ca.crt"; srv_crt = dir / "srv.crt"; srv_key = dir / "srv.key"; cli_crt = dir / "cli.crt"; cli_key = dir / "cli.key";
        write_private(srv_ext, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n");
        write_private(cli_ext, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n");
        auto run = [](std::string const& cmd, std::string_view label) { require(std::system(cmd.c_str()) == 0, label); };
        run(std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' -days 2 -nodes -subj /CN=W4cTestCA -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1", ca_key.string(), ca_crt.string()), "gen CA");
        run(std::format("openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' -nodes -subj /CN=localhost >/dev/null 2>&1 && openssl x509 -req -in '{}' -CA '{}' -CAkey '{}' -CAcreateserial -out '{}' -days 2 -extfile '{}' >/dev/null 2>&1", srv_key.string(), srv_csr.string(), srv_csr.string(), ca_crt.string(), ca_key.string(), srv_crt.string(), srv_ext.string()), "gen srv cert");
        run(std::format("openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout '{}' -out '{}' -nodes -subj /CN=w4c-ovpn-client >/dev/null 2>&1 && openssl x509 -req -in '{}' -CA '{}' -CAkey '{}' -CAcreateserial -out '{}' -days 2 -extfile '{}' >/dev/null 2>&1", cli_key.string(), cli_csr.string(), cli_csr.string(), ca_crt.string(), ca_key.string(), cli_crt.string(), cli_ext.string()), "gen cli cert");
        for (auto const& k : {srv_key, cli_key}) fs::permissions(k, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    }

    auto test_openvpn_server_cli_and_vpn_dns_bridge(TempDir const& tmp) -> void {
        require(cli::vpn_dns_bridge_available(), "vpn_dns_bridge must be enabled");
        cli::install_vpn_dns_bridge();

        fs::path ca_crt, srv_crt, srv_key, cli_crt, cli_key;
        generate_pki(tmp.path, ca_crt, srv_crt, srv_key, cli_crt, cli_key);
        auto pw_file = tmp.path / "alice.pw";
        write_private(pw_file, "w4c-secret-pass");

        auto ovpn_srv_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"server\"\n"
            "inbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; }}\n"
            "endpoints {{ openvpn-server \"ovpn-srv\" {{ listen host=\"127.0.0.1\" port=11940; transport \"udp\"; max-clients 16; address \"10.44.0.1/24\"\n"
            "users {{ user \"alice\" password-file=\"{}\"; }}\n"
            "tls {{ certificate-file \"{}\"; private-key-file \"{}\"; client-ca-file \"{}\"; verify-client-certificate \"require\"; }}\n"
            "push {{ dns \"10.44.0.53\"; search-domains \"ovpn.internal\"; ping 10; ping-restart 60; }} }} }}\n"
            "routing {{ final \"direct\"; }}\n",
            pw_file.string(), srv_crt.string(), srv_key.string(), ca_crt.string()));
        require(ovpn_srv_cfg.has_value(), ovpn_srv_cfg ? "" : "parse ovpn srv kdl: " + ovpn_srv_cfg.error());
        auto srv_ep = std::get<config::OpenVpnServerEndpoint>(ovpn_srv_cfg->endpoints[0].config);
        srv_ep.listen_port = 0;
        { // A-H2 / B-M4 / system-TUN guards
            auto ok_sys = srv_ep; ok_sys.l3.system = true; ok_sys.l3.interface_name = "ovpns-ok";
            require(cli::openvpn_server_detail::validate_endpoint_spec("sys", ok_sys).has_value(), "accept valid system=true");
            ok_sys.l3.interface_name = "bad/name";
            require(!cli::openvpn_server_detail::validate_endpoint_spec("sys", ok_sys).has_value(), "reject invalid interface-name");
            auto bad_cp = srv_ep; bad_cp.certificate_provider = "ts-cert"; bad_cp.certificate_file.clear(); bad_cp.private_key_file.clear();
            require(!cli::openvpn_server_detail::validate_endpoint_spec("cp", bad_cp).has_value(), "B-M4 reject cert-provider without files");
            cli::openvpn_server_detail::PeerSourceGuard guard(cli::openvpn_server_detail::parse_server_pools(srv_ep.addresses));
            auto mk4 = [](std::array<std::uint8_t, 4> s) {
                std::vector<std::uint8_t> p(20, 0); p[0] = 0x45; p[3] = 20; std::ranges::copy(s, p.begin() + 12); return p;
            };
            require(!guard.allow_packet(1, std::vector<std::uint8_t>(10, 0)), "A-H2 short pkt");
            require(!guard.allow_packet(1, mk4({0, 0, 0, 0})) && !guard.allow_packet(1, mk4({10, 44, 0, 1})) &&
                    !guard.allow_packet(1, mk4({192, 0, 2, 9})) && !guard.allow_packet(1, mk4({224, 0, 0, 1})), "A-H2 bad src");
            require(guard.allow_packet(1, mk4({10, 44, 0, 2})) && !guard.allow_packet(1, mk4({10, 44, 0, 3})) &&
                    !guard.allow_packet(2, mk4({10, 44, 0, 2})) && guard.allow_packet(2, mk4({10, 44, 0, 3})), "A-H2 peer bind & anti-spoof");
            guard.release(1);
            require(guard.allow_packet(3, mk4({10, 44, 0, 2})), "A-H2 lease release");
        }

        auto hooks = std::make_shared<cli::OpenVpnServerPacketHooks>();
        std::atomic<bool> saw_client_ip{false};
        std::atomic<int> tunneled_dns_hits{0};
        std::map<std::string, std::array<std::uint8_t, 4>> tun_dns_records{
            {"svc.ovpn.internal", {127, 0, 0, 1}}, {"echo-ip.ovpn.internal", {127, 0, 0, 1}}};
        hooks->on_packet = [&](std::uint32_t, std::span<std::uint8_t const> pkt, cli::OpenVpnServerPacketHooks::ReplyFn reply) {
            if (pkt.size() >= 20 && (pkt[0] >> 4u) == 4) saw_client_ip.store(true, std::memory_order_release);
            if (answer_tunneled_dns_v4(pkt, tun_dns_records, reply)) { tunneled_dns_hits.fetch_add(1, std::memory_order_relaxed); return true; }
            return false;
        };
        logging::Runtime logs;
        cli::OpenVpnServerRuntime ovpn_rt;
        auto ep_idx = ovpn_rt.configure_endpoint("ovpn-srv", srv_ep, &logs, hooks);
        require(ep_idx && *ep_idx == 0, ep_idx ? "" : "configure ovpn srv: " + ep_idx.error());
        auto ports = ovpn_rt.start();
        require(ports && ports->size() == 1 && (*ports)[0] > 0 && ovpn_rt.healthy() && ovpn_rt.bound_port(0) == (*ports)[0],
                ports ? "ovpn srv bound" : "start ovpn srv: " + ports.error());

        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-cli");
        auto cli_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"client\"\n"
            "dns {{ servers {{ openvpn \"ovpn-dns\" endpoint=\"ovpn-cli\" accept-search-domain=#true; openconnect \"oc-dns\" endpoint=\"oc-cli\" accept-search-domain=#true; }}\nfinal \"ovpn-dns\"; }}\n"
            "inbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; }}\n"
            "endpoints {{ openvpn-client \"ovpn-cli\" {{ interface-name \"ovpn-live-if\"; server host=\"127.0.0.1\" port={}; transport \"udp\"\n"
            "tls {{ server-name \"localhost\"; ca-file \"{}\"; client-cert-file \"{}\"; client-key-file \"{}\"; }}\n"
            "authentication username=\"alice\" password-file=\"{}\"; connect-timeout-ms 4000; }}\n"
            "openconnect \"oc-cli\" {{ interface-name \"oc-live-if\"; server host=\"127.0.0.1\" port=443\n"
            "tls {{ server-name \"localhost\"; ca-file \"{}\"; client-cert-file \"{}\"; client-key-file \"{}\"; }} }} }}\n"
            "routing {{ final \"ovpn-cli\"; }}\n",
            ovpn_rt.bound_port(0), ca_crt.string(), cli_crt.string(), cli_key.string(), pw_file.string(),
            ca_crt.string(), cli_crt.string(), cli_key.string()));
        require(cli_cfg.has_value(), cli_cfg ? "" : "parse ovpn cli kdl: " + cli_cfg.error());

        auto cli_io = relay::make_shared_io_context(); require(cli_io.has_value(), "ovpn cli io_context");
        auto cli_srv = relay::Server::create_shared(**cli_io); require(cli_srv.has_value(), "create ovpn cli srv");
        std::shared_ptr<relay::SnellReplayRegistry> replay;
        relay::PrincipalRegistry principals;
        configure_kdl_listener(**cli_srv, *cli_cfg, replay, principals);
        auto cli_socks = (*cli_srv)->start(0, relay::Inbound::socks5, 1, false); require(cli_socks.has_value(), "start ovpn cli");

        std::atomic<bool> probe_done{false};
        auto trigger = [&]() -> capy::task<> {
            io::tcp_socket s(**cli_io);
            if (!s.open()) {
                auto [cec] = co_await io::timeout(s.connect(io::endpoint(io::ipv4_address::loopback(), *cli_socks)),
                    std::chrono::steady_clock::now() + 5s);
                if (!cec) {
                    std::array<std::uint8_t, 3> g{5, 1, 0}; std::array<std::uint8_t, 2> gr{};
                    std::array<std::uint8_t, 10> req{5, 1, 0, 1, 10, 44, 0, 1, 0, 80};
                    if (co_await write_all(s, g) && co_await read_exact(s, gr) && co_await write_all(s, req)) {
                        for (auto dl = std::chrono::steady_clock::now() + 4s;
                             !saw_client_ip.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < dl; )
                            (void)co_await io::delay(std::chrono::steady_clock::now() + 10ms);
                    }
                }
                s.close();
            }
        };
        capy::run_async((*cli_io)->get_executor(), [&] { probe_done.store(true, std::memory_order_release); },
                        [](std::exception_ptr) noexcept { std::exit(2); })(trigger());
        drive_until(**cli_io, probe_done);

        require(saw_client_ip.load(std::memory_order_acquire) && hooks->clients_connected.load() >= 1 &&
                hooks->packets_in.load() >= 1, "OpenVpnServerRuntime observed live mTLS client & IP packet");
        auto st = ovpn_rt.stats(0);
        require(st.handshakes_completed >= 1 && st.mtls_verified_clients >= 1, "OpenVpnServerRuntime mTLS stats");

        auto bridged = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-cli");
        require(bridged && bridged->servers.size() == 1 && bridged->servers[0].address.bytes[0] == 10 &&
                bridged->servers[0].address.bytes[1] == 44 && bridged->servers[0].address.bytes[3] == 53 &&
                bridged->search_domains == std::vector<std::string>{"ovpn.internal"},
                "vpn_dns_bridge resolved live OpenVPN PUSH_REPLY via alias -> endpoint_dns_key");
        auto has_addr = [](cli::ActiveDnsContextSnapshot const& snap, std::string_view tag, std::uint8_t a, std::uint8_t b, std::uint8_t d) {
            return std::ranges::any_of(snap.server_addresses, [&](auto const& x) {
                return x.server == tag && x.address.size == 4 && x.address.bytes[0] == a && x.address.bytes[1] == b && x.address.bytes[3] == d;
            });
        };
        auto has_dom = [](cli::ActiveDnsContextSnapshot const& snap, std::string_view tag, std::string_view dom) {
            return std::ranges::any_of(snap.search_domains, [&](auto const& x) { return x.server == tag && x.domain == dom; });
        };
        auto live_ctx = cli::collect_active_dns_context(*cli_cfg->dns);
        require(has_addr(live_ctx, "ovpn-dns", 10, 44, 53) && has_dom(live_ctx, "ovpn-dns", "ovpn.internal"),
                "collect_active_dns_context observed live OpenVPN PUSH_REPLY");
        (*cli_srv)->stop();

        config::Config bad_reload = *ovpn_srv_cfg;
        std::get<config::OpenVpnServerEndpoint>(bad_reload.endpoints[0].config).certificate_file = "/nonexistent/w4c.crt";
        require(!ovpn_rt.validate_reload(bad_reload).has_value() && !ovpn_rt.reload(bad_reload, &logs).has_value() &&
                ovpn_rt.healthy() && ovpn_rt.bound_port(0) > 0, "B-M3 invalid reload pre-validated & rejected");
        { // B-M3 bind failure rolls back cleanly to previous host
            io::io_context blocker_ctx; io::udp_socket blocker(blocker_ctx);
            require(!blocker.open() && !blocker.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "bind blocker udp");
            config::Config conflict_reload = *ovpn_srv_cfg;
            auto& cep = std::get<config::OpenVpnServerEndpoint>(conflict_reload.endpoints[0].config);
            cep.listen_port = blocker.local_endpoint().port();
            require(ovpn_rt.validate_reload(conflict_reload).has_value(), "B-M3 conflict passes static validation");
            require(!ovpn_rt.reload(conflict_reload, &logs).has_value() && ovpn_rt.healthy() && ovpn_rt.bound_port(0) > 0,
                    "B-M3 bind failure rolled back previous OpenVPN server");
        }
        config::Config good_reload = *ovpn_srv_cfg;
        auto& next_ep = std::get<config::OpenVpnServerEndpoint>(good_reload.endpoints[0].config);
        next_ep.listen_port = 0; next_ep.max_clients = 32;
        require(ovpn_rt.reload(good_reload, &logs).has_value() && ovpn_rt.healthy() && ovpn_rt.bound_port(0) > 0,
                "valid OpenVPN server reload succeeded");
        std::println("  [PASS] (b) EndpointKind::openvpn_server live mTLS/IP/A-H2/B-M3/B-M4/B-M12/reload");

        // (c) B-H4 (fail-closed + live tunneled DNS) + M-8/#417#1/#419#1 (canonical gen-scoped multi-publisher) + M-14!
        {
            auto ga = relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-a", {"10.1.0.53:53"}, {"a.corp"}, false, 10);
            auto gb = relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-a", {"10.2.0.53:53"}, {"b.corp"}, false, 20);
            auto ga2 = relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-a", {"10.3.0.53:53"}, {"a2.corp"}, false, 10);
            auto la = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a", 10);
            auto lb = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a", 20);
            require(ga != 0 && gb != 0 && ga2 != 0 && la && lb && la->servers[0].address.bytes[1] == 3 && lb->servers[0].address.bytes[1] == 2,
                    "M-8 VPN DNS snapshots isolated by config_generation");
            // #417#1: tearing down newer peer preserves remaining live publisher in same generation!
            require(relay::endpoints::clear_vpn_dns_if_generation(relay::endpoints::VpnDnsKind::openvpn, "ovpn-a", ga2, 10), "clear peer ga2");
            auto la_after = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a", 10);
            require(la_after && la_after->servers[0].address.bytes[1] == 1, "#417#1 remaining live publisher survives peer teardown");
            cli::retire_vpn_dns_generation(10);
            require(!cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a", 10).has_value() &&
                    cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a", 20).has_value(),
                    "M-8 retiring gen 10 leaves gen 20 untouched");
            cli::retire_vpn_dns_generation(20);
            // #419#1: canonical bridge lookup requires matching (kind, tag, config_generation)
            require(!cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-a").has_value() &&
                    !cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "shared-if").has_value(),
                    "#419#1 zero legacy alias fallback in vpn_dns_bridge");
        }
        MockDnsResponder mock_dns;
        mock_dns.start();
        require(relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-cli",
                    {std::format("127.0.0.1:{}", mock_dns.port)}, {"ovpn.internal"}, false) != 0 &&
                relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, "oc-cli",
                    {std::format("127.0.0.1:{}", mock_dns.port)}, {}, false) != 0, "publish vpn dns snapshots");
        auto dns_tr = cli::prepare_dns_transports(*cli_cfg);
        require(dns_tr && dns_tr->size() == 2, "prepare openvpn + openconnect DNS transports");
        require(!run_protected_dns((*dns_tr)[0], "svc", 1).has_value() && mock_dns.query_count.load() == 0,
                "B-H4 openvpn DNS fails closed without tunnel Server (zero host leak)");
        auto r_def_off = run_protected_dns((*dns_tr)[0], "external.example", 1);
        require(r_def_off && r_def_off->rcode == 3 && mock_dns.query_count.load() == 0,
                "B-M11 accept_default_resolvers=#false rejects non-search FQDN locally");
        auto r_oc_def = run_protected_dns((*dns_tr)[1], "api", 1);
        require(r_oc_def && r_oc_def->rcode == 3 && mock_dns.query_count.load() == 0,
                "B-M11 accept_default_resolvers=#false skips is_default snapshot");
        require(relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-cli", {"10.44.0.53:53"}, {"ovpn.internal"}) != 0,
                "publish live tunnel DNS 10.44.0.53");
        auto both_ctx = cli::collect_active_dns_context(*cli_cfg->dns);
        require(has_addr(both_ctx, "ovpn-dns", 10, 44, 53) && has_dom(both_ctx, "ovpn-dns", "ovpn.internal") &&
                has_addr(both_ctx, "oc-dns", 127, 0, 1),
                "collect_active_dns_context aggregates OpenVPN + OpenConnect");

        // B-H4 end-to-end live tunneled DNS + Server dns-search-domain & dns-server-address routing through live OpenVPN tunnel!
        ovpn_rt.begin_drain(); ovpn_rt.stop();
        require(ovpn_rt.drained() && ovpn_rt.healthy() && ovpn_rt.bound_port(0) == 0, "ovpn srv drained & stopped");
        cli::OpenVpnServerRuntime dns_ovpn_rt;
        auto dns_ep_idx = dns_ovpn_rt.configure_endpoint("ovpn-srv", srv_ep, &logs, hooks);
        require(dns_ep_idx && *dns_ep_idx == 0 && dns_ovpn_rt.start().has_value() && dns_ovpn_rt.bound_port(0) > 0, "start dns ovpn srv");
        auto dns_ctx_cfg = config::parse_kdl(std::format(
            "schema-version 1\nrole \"client\"\n"
            "dns {{ strategy \"ipv4_only\"; servers {{ openvpn \"ovpn-dns\" endpoint=\"ovpn-cli\" accept-search-domain=#true; "
            "server \"dead-final\" type=\"udp\" host=\"127.0.0.1\" port=1; }}\n"
            "rules {{ - domain=\"svc\" dns-search-domain=\"ovpn.internal\" action=\"route\" server=\"ovpn-dns\"; "
            "- domain=\"echo-ip\" dns-server-address=\"10.44.0.53/32\" action=\"route\" server=\"ovpn-dns\"; }}\nfinal \"dead-final\"; }}\n"
            "inbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; }}\n"
            "endpoints {{ openvpn-client \"ovpn-cli\" {{ interface-name \"ovpn-live-if\"; server host=\"127.0.0.1\" port={}; transport \"udp\"\n"
            "tls {{ server-name \"localhost\"; ca-file \"{}\"; client-cert-file \"{}\"; client-key-file \"{}\"; }}\n"
            "authentication username=\"alice\" password-file=\"{}\"; connect-timeout-ms 4000; }} }}\n"
            "routing {{ final \"direct\"; }}\n",
            dns_ovpn_rt.bound_port(0), ca_crt.string(), cli_crt.string(), cli_key.string(), pw_file.string()));
        require(dns_ctx_cfg.has_value(), dns_ctx_cfg ? "" : "parse dns-ctx kdl: " + dns_ctx_cfg.error());

        auto shared_dns_io = relay::make_shared_io_context(); require(shared_dns_io.has_value(), "dns-ctx io");
        io::tcp_acceptor echo_acc(**shared_dns_io);
        auto const echo_port = open_tcp_listener(echo_acc);
        auto dns_srv = relay::Server::create_shared(**shared_dns_io); require(dns_srv.has_value(), "dns-ctx srv");
        configure_kdl_listener(**dns_srv, *dns_ctx_cfg, replay, principals);
        auto socks_dns = (*dns_srv)->start(0, relay::Inbound::socks5, 1, false); require(socks_dns.has_value(), "start dns-ctx socks5");

        std::atomic<bool> route_done{false};
        capy::run_async((*shared_dns_io)->get_executor(), [] {}, [](std::exception_ptr) noexcept {})(serve_tcp_echo(echo_acc, 2));
        auto run_ctx = [&]() -> capy::task<> {
            std::string g1, g2;
            require(co_await socks5_echo(**shared_dns_io, *socks_dns, "svc", echo_port, "dns-search-routed", g1) && g1 == "dns-search-routed",
                    "B-H4 Server dns-search-domain rule routed live query over OpenVPN tunnel");
            require(co_await socks5_echo(**shared_dns_io, *socks_dns, "echo-ip", echo_port, "dns-addr-routed", g2) && g2 == "dns-addr-routed",
                    "B-H4 Server dns-server-address rule routed live query over OpenVPN tunnel");
        };
        capy::run_async((*shared_dns_io)->get_executor(), [&] { route_done.store(true, std::memory_order_release); },
                        [](std::exception_ptr) noexcept { std::exit(2); })(run_ctx());
        drive_until(**shared_dns_io, route_done);
        require(tunneled_dns_hits.load() >= 2 && mock_dns.query_count.load() == 0, "B-H4 DNS answered exclusively inside tunnel");

        (*dns_srv)->stop(); echo_acc.close(); dns_ovpn_rt.begin_drain(); dns_ovpn_rt.stop();
        require(dns_ovpn_rt.drained() && dns_ovpn_rt.healthy() && dns_ovpn_rt.bound_port(0) == 0, "dns ovpn srv drained & stopped");
        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-cli");
        relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openconnect, "oc-cli");
        auto cleared = cli::collect_active_dns_context(*cli_cfg->dns);
        require(cleared.server_addresses.empty() && cleared.search_domains.empty(), "cleared VpnDnsRegistry empties context");
        mock_dns.shutdown();
        dns_r2_b2_detail::run_r2_b2_live_dns_and_ovpn_reload_tests(
            *ovpn_srv_cfg, srv_ep, ca_crt, cli_crt, cli_key, pw_file, logs, require, drive_until);
        std::println("  [PASS] (c) B-H4 tunneled DNS + fail-closed + B-M2 + B-M11 + Server dns-search-domain/dns-server-address");
    }
}

int main() {
    std::println("Wave 4B/4C CLI Glue Unit Tests:");
    TempDir tmp; test_snell_kdl_cli_glue(tmp); test_openvpn_server_cli_and_vpn_dns_bridge(tmp);
    std::println("All Wave 4B/4C CLI glue tests passed."); return 0;
}
