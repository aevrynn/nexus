// Wave 4B-2 loopback test: Config::endpoints masque-client <-> masque-server
// covering TLS certificate-provider, IP lease pool, advertise-routes/allow-ip,
// ICMPv4 CONNECT-IP packet exchange, version/fallback validation, and on-demand options.
import std;
import capy;
import corosio;
import config;
import crypto;
import logging;
import logging.cli;
import relay.http3_datagrams.client;
import relay.http3_datagrams.network;
import proxy.v5;
import relay;
import tls.fingerprint;
import tls.server_credential;
import cli.quic_application;
import cli.outbounds;
import cli.proxy_control_operations;
import cli.proxy_services;
import cli.mesh_outbound;
import cli.tun_enabled;
import quic.transport_options;
#include "../include/nexus/protocol_quic_tunnel.h"
#include "masque_edge_case_tests.hpp"
#include "masque_loopback_client.hpp"

namespace h3 = relay::http3_datagrams;

namespace {
    namespace io = ::corosio;
    using Clock = std::chrono::steady_clock;

    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL [masque-endpoints-loopback]: " << msg << '\n';
            std::exit(1);
        }
    }

    struct TempEnv {
        std::filesystem::path dir;
        std::string cert_file, key_file, bearer_file;
        std::string cert_pem, key_pem;
        explicit TempEnv(std::filesystem::path root)
            : dir(std::move(root)), cert_file((dir / "cert.pem").generic_string()),
              key_file((dir / "key.pem").generic_string()), bearer_file((dir / "bearer.txt").generic_string()) {}
        TempEnv(TempEnv&& other) noexcept
            : dir(std::exchange(other.dir, {})), cert_file(std::move(other.cert_file)), key_file(std::move(other.key_file)),
              bearer_file(std::move(other.bearer_file)), cert_pem(std::move(other.cert_pem)), key_pem(std::move(other.key_pem)) {}
        ~TempEnv() {
            if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        }
    };

    auto read_text(std::string const& path) -> std::string {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto make_temp_env() -> TempEnv {
        auto dir = std::filesystem::temp_directory_path() /
            ("nexus-masque-ep-" + std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempEnv env(std::move(dir));
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            env.key_file, env.cert_file);
        require(std::system(cmd.c_str()) == 0, "openssl cert generation failed");
        std::ofstream(env.bearer_file) << "wave4b2-masque-token\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(env.bearer_file, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(env.key_file, priv, std::filesystem::perm_options::replace);
        env.cert_pem = read_text(env.cert_file);
        env.key_pem = read_text(env.key_file);
        return env;
    }

    auto ip_checksum(std::span<std::uint8_t const> data) noexcept -> std::uint16_t {
        std::uint32_t sum = 0;
        for (std::size_t i = 0; i + 1 < data.size(); i += 2)
            sum += static_cast<std::uint32_t>((data[i] << 8u) | data[i + 1]);
        if (data.size() & 1u) sum += static_cast<std::uint32_t>(data.back() << 8u);
        while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
        return static_cast<std::uint16_t>(~sum);
    }

    auto build_icmpv4_echo(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                           std::uint16_t ident, std::uint16_t seq, std::string_view payload) -> std::vector<std::uint8_t> {
        std::size_t total = 20 + 8 + payload.size();
        std::vector<std::uint8_t> pkt(total, 0);
        pkt[0] = 0x45;
        pkt[2] = static_cast<std::uint8_t>(total >> 8u);
        pkt[3] = static_cast<std::uint8_t>(total & 0xffu);
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        std::ranges::copy(src, pkt.begin() + 12);
        std::ranges::copy(dst, pkt.begin() + 16);
        auto hsum = ip_checksum(std::span(pkt).first(20));
        pkt[10] = static_cast<std::uint8_t>(hsum >> 8u);
        pkt[11] = static_cast<std::uint8_t>(hsum & 0xffu);
        pkt[20] = 8; // Echo Request
        pkt[24] = static_cast<std::uint8_t>(ident >> 8u);
        pkt[25] = static_cast<std::uint8_t>(ident & 0xffu);
        pkt[26] = static_cast<std::uint8_t>(seq >> 8u);
        pkt[27] = static_cast<std::uint8_t>(seq & 0xffu);
        std::ranges::transform(payload, pkt.begin() + 28, [](char c) { return static_cast<std::uint8_t>(c); });
        auto isum = ip_checksum(std::span(pkt).subspan(20));
        pkt[22] = static_cast<std::uint8_t>(isum >> 8u);
        pkt[23] = static_cast<std::uint8_t>(isum & 0xffu);
        return pkt;
    }

    auto test_kdl_and_validation(TempEnv const& env) -> void {
        // 1. Version 2 with disable-version-fallback #true must be rejected cleanly.
        auto bad_ver_kdl = std::format(R"kdl(
            inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
            outbounds {{ outbound "direct" type="direct"; }}
            routing {{ final "direct"; }}
            endpoints {{
                masque-client "mc-bad-ver" {{
                    server host="127.0.0.1" port=8443
                    version 2
                    disable-version-fallback #true
                    authentication bearer-file="{}"
                    tls {{ server-name "localhost"; ca-file "{}"; }}
                }}
            }}
        )kdl", env.bearer_file, env.cert_file);
        auto parsed_bad = config::parse_kdl(bad_ver_kdl);
        require(parsed_bad.has_value(), parsed_bad ? "" : "parse KDL bad_ver: " + parsed_bad.error());
        auto srv = relay::Server::create_routing_only();
        require(srv.has_value(), "create routing server");
        auto res = cli::configure_outbounds(**srv, *parsed_bad, {});
        require(!res && res.error().contains("disable-version-fallback"), "reject version 2 when fallback disabled");

        // 2. Version 2 with fallback enabled + on-demand + advertise-routes must succeed cleanly.
        auto ok_kdl = std::format(R"kdl(
            inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
            outbounds {{ outbound "direct" type="direct"; }}
            routing {{ final "direct"; }}
            endpoints {{
                masque-client "mc-ok" {{
                    server host="127.0.0.1" port=8443
                    version 2
                    disable-version-fallback #false
                    on-demand #true
                    idle-timeout-s 15
                    advertise-routes "10.99.0.0/24"
                    authentication bearer-file="{}"
                    tls {{ server-name "localhost"; ca-file "{}"; }}
                }}
            }}
        )kdl", env.bearer_file, env.cert_file);
        auto custom_alpn = ok_kdl;
        custom_alpn.insert(custom_alpn.find("server-name "), "alpn \"h3\"; ");
        require(!config::parse_kdl(custom_alpn), "MASQUE client uses protocol-defined ALPN");
        auto parsed_ok = config::parse_kdl(ok_kdl);
        require(parsed_ok.has_value(), parsed_ok ? "" : "parse KDL ok: " + parsed_ok.error());
        auto srv2 = relay::Server::create_routing_only();
        require(srv2.has_value(), "create routing server 2");
        auto ok = cli::configure_outbounds(**srv2, *parsed_ok, {});
        require(ok.has_value(), ok ? "" : ok.error());

        // 3. MASQUE server endpoint validation: versions without 3 rejected; disjoint advertise/allow rejected.
        cli::quic_application::Runtime rt;
        config::Http3ServerEndpoint bad_srv{};
        bad_srv.listen_host = "127.0.0.1";
        bad_srv.listen_address = {127, 0, 0, 1};
        bad_srv.listen_port = 0;
        bad_srv.certificate_file = env.cert_file;
        bad_srv.private_key_file = env.key_file;
        auto server_options = std::format(R"(version 1 2
authority "localhost"
listen-address "127.0.0.1"
authentication bearer-file="{}"
address "10.99.0.1/24"
advertise-routes "10.99.0.0/24"
)", env.bearer_file);
        bad_srv.application = {
            .library = "module:masque", .protocol = "masque-server",
            .structured_options = config::PluginSpec::parse_options(server_options).value()
        };
        auto ver_rej = rt.configure_endpoint("ms-bad-ver", bad_srv);
        require(!ver_rej && ver_rej.error().contains("version"), "reject masque-server without version 3");
        server_options.replace(0, std::string_view("version 1 2").size(), "version 3");
        server_options += "allow-ip \"198.51.100.0/24\"\n";
        bad_srv.application.structured_options = config::PluginSpec::parse_options(server_options).value();
        auto ov_rej = rt.configure_endpoint("ms-disjoint", bad_srv);
        require(!ov_rej && ov_rej.error().contains("allow-ip"), "reject disjoint advertise-routes and allow-ip");

        // 4. B-H5: system MASQUE client endpoint with non-direct detour must resolve lower-hop or fail closed!
        {
            cli::tun_enabled::Runtime tun_rt;
            config::Config det_cfg{};
            auto system_kdl = ok_kdl;
            auto first = system_kdl.find("on-demand");
            system_kdl.replace(first, system_kdl.find("advertise-routes", first) - first, "system #true\n");
            auto system_cfg = config::parse_kdl(system_kdl);
            require(system_cfg.has_value(), system_cfg ? "" : system_cfg.error());
            auto mc_blk = std::get<config::Http3ClientEndpoint>(system_cfg->endpoints.front().config);
            require(mc_blk.l3.system, "system endpoint projection");
            mc_blk.detour = "block"; mc_blk.detour_index = 1;
            config::NamedEndpoint ep_blk{"mc-det-blk", mc_blk};
            auto r_blk = tun_rt.configure_endpoint(ep_blk, det_cfg);
            require(!r_blk.has_value(), "B-H5 reject system masque-client detour=block");

            config::Http3ClientEndpoint mc_bad = mc_blk;
            mc_bad.detour = "missing"; mc_bad.detour_index = 99;
            config::NamedEndpoint ep_bad{"mc-det-bad", mc_bad};
            auto r_bad = tun_rt.configure_endpoint(ep_bad, det_cfg);
            require(!r_bad.has_value(), "B-H5 reject system masque-client unresolved detour_index");

#ifdef NEXUS_ENABLE_TUN
            config::NamedTcpProxyOutbound hop{};
            hop.name = "lower-hop";
            hop.config.host = "198.51.100.10"; hop.config.port = 1080; hop.config.udp = true;
            hop.config.plugin = config::PluginSpec{.library = "module:socks5"};
            det_cfg.tcp_proxy_outbounds.push_back(hop);
            config::Http3ClientEndpoint mc_ok = mc_blk;
            mc_ok.detour = "lower-hop"; mc_ok.detour_index = 2;
            config::NamedEndpoint ep_ok{"mc-det-ok", mc_ok};
            auto r_ok = tun_rt.configure_endpoint(ep_ok, det_cfg);
            require(r_ok.has_value(), r_ok ? "" : "B-H5 accept valid detour lower-hop: " + r_ok.error());
#endif
        }
    }

    auto test_masque_server_client_loopback(TempEnv const& env, bool system = false) -> void {
        // Parse a real KDL config containing certificate-provider + masque-server + masque-client endpoints.
        auto kdl = std::format(R"kdl(
            certificate-providers {{
                tailscale "ts-cert" endpoint="ts-ep"
            }}
            inbounds {{
                inbound "local-in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}
            }}
            outbounds {{
                outbound "direct" type="direct"
            }}
            routing {{
                final "direct"
            }}
            endpoints {{
                tailscale "ts-ep" {{
                    hostname "ts-ep"
                    ephemeral #true
                }}
                masque-server "ms-srv" {{
                    listen host="127.0.0.1" port=443
                    system #{}
                    interface-name "nxm-test0"
                    version 3
                    authority "localhost"
                    authentication bearer-file="{}"
                    tls {{ certificate-provider "ts-cert"; }}
                    address "10.99.0.1/24"
                    client-address "{}"
                    advertise-routes "10.99.0.0/24" "198.51.100.0/24"
                    allow-ip "10.99.0.0/24"
                }}
            }}
        )kdl", system ? "true" : "false", env.bearer_file, system ? "10.99.0.8/29" : "10.99.0.0/29");
        auto parsed = config::parse_kdl(kdl);
        require(parsed.has_value(), parsed ? "" : parsed.error());
        require(parsed->certificate_providers.size() == 1 && parsed->endpoints.size() == 2, "parsed provider & endpoints");

        // Prepare certificate-provider scope and load live PEM into its AtomicServerCredential.
        cli::CertificateProviderScope cert_scope;
        auto prep = cert_scope.prepare(parsed->certificate_providers);
        require(prep.has_value(), prep ? "" : prep.error());
        auto cred_erased = cli::resolve_certificate_provider("ts-cert");
        require(cred_erased != nullptr, "resolved named certificate-provider ts-cert");
        auto atomic_cred = std::static_pointer_cast<tls::AtomicServerCredential>(cred_erased);
        auto updated = atomic_cred->update_pem(env.cert_pem, env.key_pem);
        require(updated.has_value() && atomic_cred->generation() == 1, "installed dynamic cert into certificate-provider");

        // Start masque-server endpoint on ephemeral port 0 using the dynamic certificate-provider!
        auto srv_ep = std::get<config::Http3ServerEndpoint>(parsed->endpoints[1].config);
        srv_ep.listen_port = 0; // bind ephemeral port for loopback test
        auto hooks = std::make_shared<cli::quic_application::Http3UserspacePortHooks>();

        // B-H2: pass a shared_ptr<relay::Server> accounting owner and drop caller's reference BEFORE running live sessions!
        auto acct_srv_exp = relay::Server::create_routing_only();
        require(acct_srv_exp.has_value(), "create accounting server for B-H2");
        std::shared_ptr<relay::Server> acct_srv(std::move(*acct_srv_exp));

        cli::quic_application::Runtime server_rt;
        auto idx = server_rt.configure_endpoint("ms-srv", srv_ep, nullptr, nullptr, hooks);
        require(idx.has_value(), idx ? "" : idx.error());
        auto ports = server_rt.start_endpoints(acct_srv, 1);
        require(ports.has_value() && ports->size() == 1 && (*ports)[0] != 0, ports ? "bound port 0" : ports.error());
        acct_srv.reset(); // Caller drops its ref while MASQUE server keeps running (simulates TCP reload)!
        auto bound_port = (*ports)[0];
        require(server_rt.endpoint_bound_port(*idx) == bound_port, "endpoint_bound_port matches");

        // Also verify two simultaneous MASQUE server endpoints share an accounting owner without prepare_routing collisions!
        {
            auto multi_srv_exp = relay::Server::create_routing_only();
            require(multi_srv_exp.has_value(), "create multi accounting server");
            std::shared_ptr<relay::Server> multi_srv(std::move(*multi_srv_exp));
            cli::quic_application::Runtime multi_rt;
            auto i1 = multi_rt.configure_endpoint("ms-a", srv_ep);
            auto i2 = multi_rt.configure_endpoint("ms-b", srv_ep);
            require(i1.has_value() && i2.has_value(), "configure two masque endpoints");
            auto mp = multi_rt.start_endpoints(multi_srv, 1);
            require(mp.has_value() && mp->size() == 2 && (*mp)[0] != 0 && (*mp)[1] != 0 && (*mp)[0] != (*mp)[1],
                    mp ? "two distinct masque ports" : mp.error());
            multi_srv.reset();
            multi_rt.stop();
            require(multi_rt.healthy(), "multi masque endpoints stopped cleanly after caller dropped accounting owner");
        }

        // Also validate masque-client KDL wiring pointing at our live masque-server port.
        auto client_kdl = std::format(R"kdl(
            inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
            outbounds {{ outbound "direct" type="direct"; }}
            routing {{ final "direct"; }}
            endpoints {{
                masque-client "mc-ep" {{
                    server host="127.0.0.1" port={}
                    version 3
                    authority "localhost"
                    on-demand #true
                    idle-timeout-s 15
                    advertise-routes "10.99.0.0/24"
                    authentication bearer-file="{}"
                    tls {{ server-name "localhost"; ca-file "{}"; }}
                }}
            }}
        )kdl", bound_port, env.bearer_file, env.cert_file);
        auto client_cfg = config::parse_kdl(client_kdl);
        require(client_cfg.has_value(), client_cfg ? "" : client_cfg.error());
        auto client_srv = relay::Server::create_routing_only();
        require(client_srv.has_value(), "routing server for masque-client");
        auto configured = cli::configure_outbounds(**client_srv, *client_cfg, {});
        require(configured.has_value(), configured ? "" : configured.error());

        // Run TWO sequential CONNECT-IP client sessions against masque-server to verify:
        // 1) TLS with certificate-provider, 2) IP lease pool assignment & release/re-acquire,
        // 3) advertise-routes intersected with allow-ip (10.99.0.0/24 only, NOT 198.51.100.0/24),
        // 4) real IPv4 ICMP Echo Request -> Server UserspaceIpServerPort -> ICMP Echo Reply roundtrip!
        auto run_session = [&](std::uint16_t seq, std::array<std::uint8_t, 4>& leased_v4_out) {
            io::io_context ctx;
            quic::TransportOptions topts{.enable_datagrams = true};
            topts.idle_timeout = std::chrono::milliseconds(150);
            auto const& endpoint = std::get<config::Http3ClientEndpoint>(client_cfg->endpoints.front().config);
            auto binding = h3::Binding::load(endpoint.application, h3::Role::client);
            require(binding.has_value(), binding ? "" : binding.error());
            auto prof = h3::ClientProfile::load(std::move(*binding), "localhost", env.cert_file,
                "localhost", 0x001d, false, topts, tls::Fingerprint::native, {}, {});
            require(prof.has_value(), prof ? "" : prof.error());
            h3::Client<> client(ctx, **prof);
            auto start_ok = client.start(io::endpoint(io::ipv4_address::loopback(), bound_port));
            require(start_ok.has_value(), start_ok ? "" : start_ok.error());
            bool passed = false;
            std::string fail_stage = "init";
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{client};
                auto deadline = Clock::now() + std::chrono::seconds(8);
                fail_stage = "wait_http_ready";
                if (!co_await client.wait_http_ready(deadline)) {
                    fail_stage = std::format("wait_http_ready failed server_healthy={}", server_rt.healthy());
                    co_return capy::results<>{};
                }
                fail_stage = "connect_ip";
                if (!co_await client.connect_ip(deadline)) {
                    fail_stage = std::format("connect_ip failed status={} leases={} released={} ready={} srv_ok={}",
                        client.connect_status(), hooks->leases_acquired.load(), hooks->leases_released.load(),
                        client.ready(), server_rt.healthy());
                    co_return capy::results<>{};
                }
                fail_stage = "wait_assign";
                while (client.ready() && Clock::now() < deadline) {
                    client.rx_event().clear();
                    auto* state = client.network();
                    if (state && !state->addresses.empty() && !state->routes.empty()) break;
                    auto [ec] = co_await io::timeout(client.rx_event().wait(), deadline);
                    if (ec) break;
                }
                auto* state = client.network();
                if (!state || state->addresses.empty() || state->addresses.front().address.family != 4 ||
                    state->routes.size() != 1) co_return capy::results<>{};
                if (system && server_rt.endpoint_device_name(*idx) != "nxm-test0") {
                    fail_stage = "system device unavailable";
                    co_return capy::results<>{};
                }
                auto const& route = state->routes.front();
                if (route.start.address.bytes[0] != 10 || route.start.address.bytes[1] != 99 ||
                    route.end.family != 4 || route.end.bytes[3] != 255) {
                    fail_stage = "route_mismatch";
                    co_return capy::results<>{};
                }
                std::copy_n(state->addresses.front().address.bytes, 4, leased_v4_out.begin());
                auto blocked = build_icmpv4_echo(leased_v4_out, {198, 51, 100, 5}, 0x4242, seq, "drop-me");
                if (client.try_send(blocked) != h3::IpWrite::denied) {
                    fail_stage = "unexpected route admission";
                    co_return capy::results<>{};
                }

                // Send allowed ICMP Echo Request to server tunnel IP 10.99.0.1 -> expect Echo Reply!
                fail_stage = "send_ping";
                auto ping = build_icmpv4_echo(leased_v4_out, {10, 99, 0, 1}, 0x4242, seq, "wave4b2-ping");
                if (!client.send(ping)) co_return capy::results<>{};
                fail_stage = "recv_reply";
                auto reply = co_await masque_loopback::receive_ip(client, deadline);
                if (!reply || reply->size() < 28) {
                    fail_stage = std::format("recv_reply empty/short in={} out={}", hooks->packets_in.load(), hooks->packets_out.load());
                    co_return capy::results<>{};
                }
                auto bytes = std::span(*reply);
                if ((*reply)[0] != 0x45 || (*reply)[9] != 1 || ip_checksum(bytes.first(20)) ||
                    ip_checksum(bytes.subspan(20))) { fail_stage = "reply framing"; co_return capy::results<>{}; }
                constexpr std::array<std::uint8_t, 4> server_ip{10, 99, 0, 1};
                if (!std::ranges::equal(bytes.subspan(12, 4), server_ip) ||
                    !std::ranges::equal(bytes.subspan(16, 4), leased_v4_out)) {
                    fail_stage = "reply addresses"; co_return capy::results<>{};
                }
                if (bytes[20] != 0 || !std::ranges::equal(bytes.subspan(24), std::span(ping).subspan(24))) {
                    fail_stage = "reply ICMP payload"; co_return capy::results<>{};
                }
                passed = true;
                co_return capy::results<>{};
            };
            bool done = false;
            capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; ctx.stop(); },
                [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(
                [](auto& c, auto op) -> capy::task<> { (void)co_await capy::when_all(c.run(), std::move(op)); }(client, ops()));
            while (!done) { ctx.restart(); ctx.run(); }
            client.finish();
            require(passed, "MASQUE CONNECT-IP loopback session failed at: " + fail_stage);
        };

        std::array<std::uint8_t, 4> ip1{}, ip2{};
        run_session(1, ip1);
        auto first = static_cast<std::uint8_t>(system ? 8 : 2);
        require(ip1 == std::array<std::uint8_t, 4>{10, 99, 0, first}, "first lease uses the configured prefix");
        if (system) {
            auto deadline = Clock::now() + std::chrono::seconds(3);
            while (!server_rt.endpoint_device_name(*idx).empty() && Clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            require(server_rt.endpoint_device_name(*idx).empty(), "system device closes when its lease retires");
        } else {
            std::unique_lock lock(hooks->mu);
            bool released = hooks->cv.wait_for(lock, std::chrono::seconds(3), [&] {
                return hooks->leases_released.load(std::memory_order_acquire) >= 1;
            });
            require(released, "first session lease released after idle timeout");
        }
        run_session(2, ip2);
        auto second = static_cast<std::uint8_t>(system ? 8 : 3);
        require(ip2 == std::array<std::uint8_t, 4>{10, 99, 0, second}, "second lease can acquire the full fixed or rotating pool");
        if (!system) {
            require(hooks->leases_acquired.load() >= 2 && hooks->leases_released.load() >= 1, "lease pool acquired & rotated across sessions");
            require(hooks->packets_in.load() == 2 && hooks->packets_out.load() == 2,
                    "disallowed packet dropped & 2 allowed ICMP echoes replied");
        }

        server_rt.stop();
        require(server_rt.healthy(), "masque-server stopped cleanly");
    }
}

auto main(int argc, char** argv) -> int {
    auto env = make_temp_env();
    if (argc == 2 && std::string_view(argv[1]) == "--system-tun") {
        test_masque_server_client_loopback(env, true);
        std::cout << "masque-endpoints-loopback-unit: system TUN PASS\n";
        return 0;
    }
    masque_r2_b2_detail::packet_device_rollback(require);
    test_kdl_and_validation(env);
    test_masque_server_client_loopback(env);
    masque_r2_b2_detail::run_masque_r2_b2_tests(env, require);
    std::cout << "masque-endpoints-loopback-unit: PASS\n";
    return 0;
}
