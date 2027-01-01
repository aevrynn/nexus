#include "../include/nexus/protocol_quic_tunnel.h"
import std;
import cli.outbounds;
import config;
import crypto;
import dns.local_config;
import quic.transport_options;
import quic.h3_datagram_boundary;
import quic.h3_datagram_session;
import quic.http3_client_profile;
import relay.http3_datagrams.client;
import relay.http3_datagrams.listener;
import net.datagram_driver;
import net.datagram_frame;
import packet;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.ech_config;
import quic.native_memory;
import quic.tls_server;
import quic.varint;
import tcp.receive;
import tcp.send;
import tls.certificate_trust;
import tls.client_auth;
import tls.fingerprint;
import tls.server_credential;
import capy;
import corosio;
import nghttp3;
import ngtcp2;
import relay;
import relay.l3_mux;
#include "masque_loopback_client.hpp"
#include "masque_test_listener.hpp"

namespace io = ::corosio;
namespace m = relay::http3_datagrams;
using Clock = std::chrono::steady_clock;

namespace {
    struct TempDir {
        std::filesystem::path dir;
        std::string cert_file, key_file, bearer_file, bad_bearer_file, resolv_file, hosts_file;
        TempDir(std::filesystem::path d, std::string c, std::string k, std::string bf, std::string bb, std::string r, std::string h)
            : dir(std::move(d)), cert_file(std::move(c)), key_file(std::move(k)), bearer_file(std::move(bf)),
              bad_bearer_file(std::move(bb)), resolv_file(std::move(r)), hosts_file(std::move(h)) {}
        TempDir(TempDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert_file(std::move(o.cert_file)), key_file(std::move(o.key_file)),
              bearer_file(std::move(o.bearer_file)), bad_bearer_file(std::move(o.bad_bearer_file)),
              resolv_file(std::move(o.resolv_file)), hosts_file(std::move(o.hosts_file)) {}
        TempDir& operator=(TempDir&&) = delete;
        ~TempDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp_files() -> std::optional<TempDir> {
        auto dir = std::filesystem::temp_directory_path() /
                   ("nexus-masque-loopback-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string(),
                    (dir / "bearer.txt").string(), (dir / "bad_bearer.txt").string(),
                    (dir / "resolv").string(), (dir / "hosts").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key_file, out.cert_file);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        std::ofstream(out.bearer_file) << "approved\n";
        std::ofstream(out.bad_bearer_file) << "rejected\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(out.bearer_file, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(out.bad_bearer_file, priv, std::filesystem::perm_options::replace);
        std::ofstream(out.resolv_file) << "nameserver 127.0.0.1\n";
        std::ofstream(out.hosts_file) << "127.0.0.1 localhost\n"
            "127.0.0.2 fallback.test\n127.0.0.1 fallback.test\n"
            "127.0.0.1 rejected.test\n127.0.0.2 rejected.test\n";
        return out;
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto read_bytes(std::string const& path) -> ::crypto::Bytes {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }


}

#include "support/masque_ip_addresses.hpp"
#include "support/masque_spki_pin_test.hpp"
#include "masque_ip_peer.hpp"

auto main() -> int {
    if (!check_address_replacement()) {
        std::println(std::cerr, "CONNECT-IP address replacement did not retire active flows");
        return 26;
    }
    auto tmp = make_temp_files();
    if (!tmp) return 1;
    auto cert = read_bytes(tmp->cert_file);
    auto key = read_bytes(tmp->key_file);
    auto credential = tls::ServerCredential::create_file_contents(cert, key);
    ::crypto::cleanse(key);
    if (!credential) return 2;

    auto spec = masque_test::inbound(tmp->bearer_file);
    auto binding = m::Binding::load(spec, m::Role::inbound);
    auto accounting = relay::Server::create_routing_only();
    if (!binding || !accounting) return 3;
    m::ListenerConfig cfg{std::move(*binding), 8 << 20, std::chrono::seconds(5),
        relay::TrafficProtocol::masque_udp, relay::TrafficProtocol::masque_ip};
    dns::LocalSnapshotSource snapshots(tmp->resolv_file, tmp->hosts_file, std::chrono::milliseconds(50));

    io::io_context ctx;
    io::udp_socket udp_echo(ctx);
    auto ep4 = io::endpoint(io::ipv4_address::loopback(), 0);
    if (udp_echo.open(ep4.address().family()) || udp_echo.bind(ep4))
        return 4;
    auto echo_port = udp_echo.local_endpoint().port();

    io::udp_socket other(ctx);
    if (other.open(ep4.address().family()) || other.bind(ep4)) return 6;
    m::Listener listener(ctx, cfg, &*credential, {}, snapshots, nullptr, **accounting);
    auto bound = listener.prepare(io::endpoint(io::ipv4_address::loopback(), 0));
    if (!bound) return 5;
    listener.start();

    bool stop_echo = false;
    auto echo_loop = [&]() -> capy::task<> {
        std::array<std::uint8_t, 2048> buf{};
        while (!stop_echo) {
            io::endpoint peer;
            auto [ec, n] = co_await io::timeout(
                udp_echo.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer),
                Clock::now() + std::chrono::seconds(5));
            if (ec) co_return;
            // Only the originally authorized peer can contribute a reply.
            constexpr std::array<std::uint8_t, 1> stray{99};
            (void)co_await other.send_to(capy::const_buffer(stray.data(), stray.size()), peer);
            (void)co_await udp_echo.send_to(capy::const_buffer(buf.data(), n), peer);
        }
    };

    int result = 0;
    bool clients_done = false; std::stop_source udp_stop;
    auto run_clients = [&]() -> capy::task<> {
        struct Shutdown { bool& s; io::udp_socket& u; m::Listener& l;
            ~Shutdown() { s = true; u.close(); l.stop(); } } shutdown{stop_echo, udp_echo, listener};
        auto deadline = Clock::now() + std::chrono::seconds(5);

        // 1. Approved bearer + uTLS Firefox CONNECT-UDP roundtrip
        {
            auto prof = masque_loopback::profile(
                "localhost", tmp->cert_file, "localhost", tmp->bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::firefox);
            if (!prof) { result = 10; co_return; }
            m::Client<> client(ctx, **prof);
            if (!client.start(*bound)) { result = 11; co_return; }
            std::stop_callback sc(udp_stop.get_token(), [&]() noexcept { client.request_stop(); });
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{client};
                auto stream = co_await masque_loopback::open_udp(client, echo_port, deadline);
                if (!stream || client.connect_status() != 200) { result = 12; co_return capy::results<>{}; }
                std::string_view msg = "hello-masque-udp";
                if (client.send_udp_stream(*stream, as_u8(msg)) != m::UdpWrite::sent) { result = 13; co_return capy::results<>{}; }
                auto rx = co_await client.receive_udp_stream(*stream, deadline);
                if (!rx || std::string_view(reinterpret_cast<char const*>(rx->data()), rx->size()) != msg) {
                    result = 14; co_return capy::results<>{};
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            client.finish();
            if (result || udp_stop.stop_requested()) co_return;
        }

        // 2. Wrong bearer rejected by MASQUE listener
        {
            auto prof = masque_loopback::profile(
                "localhost", tmp->cert_file, "localhost", tmp->bad_bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome);
            if (!prof) { result = 15; co_return; }
            m::Client<> bad_client(ctx, **prof);
            if (!bad_client.start(*bound)) { result = 16; co_return; }
            std::stop_callback sc(udp_stop.get_token(), [&]() noexcept { bad_client.request_stop(); });
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{bad_client};
                if (co_await masque_loopback::open_udp(bad_client, echo_port, Clock::now() + std::chrono::seconds(3)) || bad_client.connect_status() < 400) {
                    result = 17;
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(bad_client.run(), ops());
            bad_client.finish();
            if (result || udp_stop.stop_requested()) co_return;
        }

        // 2b. Independent SPKI public-key pinning (P-256 + KDL/relay + wrong SPKI fail-closed)
        if (auto spki_rc = co_await run_spki_pin_loopback_checks(ctx, *bound, echo_port, *tmp, cert, *credential, udp_stop.get_token()); spki_rc != 0) {
            result = spki_rc; co_return;
        }

        clients_done = true;
        stop_echo = true; udp_echo.close(); listener.stop();
    };

    capy::run_async(ctx.get_executor(), udp_stop.get_token())(echo_loop());
    capy::run_async(ctx.get_executor(), udp_stop.get_token())(run_clients());
    ctx.run_for(std::chrono::seconds(8));
    bool timed_out = !clients_done;
    udp_stop.request_stop(); stop_echo = true; udp_echo.close(); listener.stop(); ctx.restart(); ctx.run();
    if (timed_out || result != 0) return result ? result : 99;
    if (auto ed_rc = run_ed25519_safari_loopback(*tmp, cfg, snapshots); ed_rc != 0) return ed_rc;
    if (auto r_rc = run_kdl_relay_spki_loopback(*tmp, cert, cfg, *credential, snapshots); r_rc != 0) return r_rc;

    // 3. CONNECT-IP loopback over real UDP (ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT + IPv4/IPv6 echo + dynamic address rotation)
    using namespace masque_ip_peer;
    auto ip_server_spki = tls::extract_certificate_spki_der(credential->certificate());
    if (!ip_server_spki) return 56;
    for (bool use_spki_pin : {false, true}) {
        io::io_context ip_ctx;
        io::udp_socket srv_sock(ip_ctx);
        auto ep = io::endpoint(io::ipv4_address::loopback(), 0);
        if (srv_sock.open(ep.address().family()) || srv_sock.bind(ep)) return 18;
        auto srv_ep = srv_sock.local_endpoint();
        SrvFactory fac{*credential, srv_ep};
        q::DatagramPort<SrvFactory, 2, 8, 8, false> srv_port(fac);
        net::DatagramDriver<decltype(srv_port)> srv_drv(srv_sock, srv_port);
        fac.ev = &srv_drv.changed();

        auto prof = use_spki_pin
            ? masque_loopback::profile("spoofed-ip.example", "", "localhost", tmp->bearer_file, 0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, *ip_server_spki, true)
            : masque_loopback::profile("localhost", tmp->cert_file, "localhost", tmp->bearer_file, 0x001d, false,
                quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, {}, true);
        if (!prof) return 19;
        m::Client<> ip_client(ip_ctx, **prof);
        if (!ip_client.start(srv_ep)) return 20;

        bool ip_done = false; std::stop_source ip_stop;
        auto ip_test = [&]() -> capy::task<capy::results<>> {
            struct Fin {
                m::Client<>& c; SrvFactory& f; decltype(srv_port)& p; decltype(srv_drv)& d; io::udp_socket& s;
                ~Fin() { c.request_stop(); f.joined = true; p.request_stop(); d.finish(); s.close(); }
            } fin{ip_client, fac, srv_port, srv_drv, srv_sock};
            auto deadline = Clock::now() + std::chrono::seconds(5);
            if (!co_await ip_client.connect_ip(deadline)) { result = 21; co_return capy::results<>{}; }
            while (ip_client.ready() && Clock::now() < deadline) {
                ip_client.rx_event().clear();
                auto* state = ip_client.network();
                if (state && state->addresses.size() == 2 && state->routes.size() == 2) break;
                auto [ec] = co_await io::timeout(ip_client.rx_event().wait(), deadline);
                if (ec) break;
            }
            auto* state = ip_client.network();
            if (!state || state->addresses.size() != 2 || state->routes.size() != 2 ||
                state->addresses[0].address.bytes[3] != 2) { result = 22; co_return capy::results<>{}; }
            auto revision = state->revision;
            std::vector<std::uint8_t> pkt{0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 10, 0, 2, 198, 51, 100, 42, 1, 2, 3, 4};
            auto checksum = packet::internet_checksum(std::span(pkt).first(20));
            pkt[10] = static_cast<std::uint8_t>(checksum >> 8);
            pkt[11] = static_cast<std::uint8_t>(checksum);
            if (!ip_client.send(pkt)) { result = 23; co_return capy::results<>{}; }
            auto rx = co_await masque_loopback::receive_ip(ip_client, deadline);
            auto expected = IpServerHooks::reply(pkt);
            if (!rx || expected.empty() || !std::ranges::equal(*rx, std::span(expected).subspan(1))) { result = 24; co_return capy::results<>{}; }

            // The peer's QUIC DATAGRAM limit forces the 1280-byte IPv6 packet over reliable DATA.
            std::vector<std::uint8_t> payload(1232, 0x57);
            std::array<std::uint8_t, 16> local{0xfd, 0x10};
            local[15] = 2;
            auto sized = ::packet::make_udp6(local, {0xfd, 0x11}, 12345, 53, payload, 1280);
            if (!sized || sized->size() != 1280 || !ip_client.send(*sized)) { result = 27; co_return capy::results<>{}; }
            auto large = co_await masque_loopback::receive_ip(ip_client, deadline);
            expected = IpServerHooks::reply(*sized);
            if (!fac.bundle || !fac.bundle->hooks.large_capsule || !large || expected.empty() ||
                !std::ranges::equal(*large, std::span(expected).subspan(1))) { result = 28; co_return capy::results<>{}; }
            pkt.back() = 99;
            if (!ip_client.send(pkt)) { result = 25; co_return capy::results<>{}; }
            while (ip_client.ready() && Clock::now() < deadline) {
                ip_client.rx_event().clear();
                state = ip_client.network();
                if (state && state->revision > revision) break;
                auto [ec] = co_await io::timeout(ip_client.rx_event().wait(), deadline);
                if (ec) break;
            }
            state = ip_client.network();
            if (!state || state->revision <= revision || state->addresses.size() != 1 ||
                state->addresses.front().address.bytes[3] != 99 || state->routes.size() != 1 ||
                ip_client.try_send(pkt) != m::IpWrite::denied ||
                ip_client.try_send(*sized) != m::IpWrite::denied) result = 25;
            co_return capy::results<>{};
        };

        auto run_all = [&]() -> capy::task<> { (void)co_await capy::when_all(srv_drv.run(), ip_client.run(), ip_test()); ip_client.finish(); srv_port.stop(); ip_done = true; };
        capy::run_async(ip_ctx.get_executor(), ip_stop.get_token())(run_all());
        ip_ctx.run_for(std::chrono::seconds(8));
        if (!ip_done) { ip_stop.request_stop(); ip_client.request_stop(); fac.joined = true; srv_port.request_stop(); srv_drv.finish(); srv_sock.close(); ip_ctx.restart(); ip_ctx.run(); return result ? result : 57; }
        if (result != 0) return result;
    }

    std::println("MASQUE outbound loopback (CONNECT-UDP, bad bearer, CONNECT-IP address updates and Capsule fallback) passed");
}
