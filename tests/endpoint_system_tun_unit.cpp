// Non-root cross-platform unit & loopback tests for top-level endpoint OS TUN support.
#include "tls/mtls_test_pki.hpp"
import std;
import cli.endpoint_system_tun;
import cli.endpoint_tun_config;
import net.udp_socket;
import cli.ip_listener;
import cli.outbounds;
import cli.proxy_http_endpoints;
import cli.vpn_dns_bridge;
import config;
import packet.endpoint_tun;
import packet.endpoint_tun_loopback;
import platform.os_fs;
import relay;

namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {
    auto require(bool cond, std::string_view msg, std::source_location loc = std::source_location::current()) -> void {
        if (!cond) {
            std::cerr << "FAIL line " << loc.line() << ": " << msg << '\n';
            std::exit(1);
        }
    }

    struct TempDir {
        fs::path path;
        TempDir() {
            auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            path = fs::temp_directory_path() / std::format("nexus_ep_tun_{}", stamp);
            std::error_code ec;
            fs::remove_all(path, ec);
            auto dir_ok = platform::ensure_private_directory(path);
            require(dir_ok.has_value(), dir_ok ? "" : dir_ok.error());
        }
        ~TempDir() {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    };

    auto write_private(fs::path const& p, std::string_view content) -> void {
        auto ok = platform::write_private_file_atomic(p, content, false, true);
        require(ok.has_value(), ok ? "" : ok.error());
    }

    auto kdl_path(fs::path const& p) -> std::string {
        std::string out;
        for (char ch : p.string()) {
            if (ch == '\\' || ch == '"') out.push_back('\\');
            out.push_back(ch);
        }
        return out;
    }

    auto generate_pki(fs::path const& dir, fs::path& ca_crt, fs::path& srv_crt,
                      fs::path& srv_key, fs::path& cli_crt, fs::path& cli_key) -> void {
        ca_crt = dir / "ca.crt"; srv_crt = dir / "srv.crt"; srv_key = dir / "srv.key";
        cli_crt = dir / "cli.crt"; cli_key = dir / "cli.key";
        auto ca = mtls_test::make_ca("EpTunCA", mtls_test::KeyKind::ecdsa_p256);
        auto srv = mtls_test::make_leaf("localhost", "DNS:localhost,IP:127.0.0.1", true, mtls_test::KeyKind::ecdsa_p256, ca);
        auto cli = mtls_test::make_leaf("ep-tun-client", "", false, mtls_test::KeyKind::ecdsa_p256, ca);
        write_private(ca_crt, ca.cert_pem);
        write_private(srv_crt, srv.cert_pem);
        write_private(srv_key, srv.key_pem);
        write_private(cli_crt, cli.cert_pem);
        write_private(cli_key, cli.key_pem);
    }

    auto make_ipv4_udp(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                       std::uint16_t sport, std::uint16_t dport, std::string_view payload)
        -> std::vector<std::uint8_t> {
        auto ulen = static_cast<std::uint16_t>(8u + payload.size());
        auto tot = static_cast<std::uint16_t>(20u + ulen);
        std::vector<std::uint8_t> p(tot, 0);
        p[0] = 0x45; p[2] = static_cast<std::uint8_t>(tot >> 8u); p[3] = static_cast<std::uint8_t>(tot);
        p[8] = 64; p[9] = 17;
        std::ranges::copy(src, p.begin() + 12);
        std::ranges::copy(dst, p.begin() + 16);
        std::uint32_t sum = 0;
        for (std::size_t i = 0; i < 20; i += 2) sum += (static_cast<std::uint32_t>(p[i]) << 8u) | p[i + 1];
        while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
        auto csum = static_cast<std::uint16_t>(~sum);
        p[10] = static_cast<std::uint8_t>(csum >> 8u); p[11] = static_cast<std::uint8_t>(csum);
        p[20] = static_cast<std::uint8_t>(sport >> 8u); p[21] = static_cast<std::uint8_t>(sport);
        p[22] = static_cast<std::uint8_t>(dport >> 8u); p[23] = static_cast<std::uint8_t>(dport);
        p[24] = static_cast<std::uint8_t>(ulen >> 8u); p[25] = static_cast<std::uint8_t>(ulen);
        std::ranges::copy(payload, p.begin() + 28);
        return p;
    }

    auto parse_v4_cidr_ip(std::string_view cidr) -> std::optional<std::array<std::uint8_t, 4>> {
        auto parsed = packet::parse_tun_cidr(cidr, false);
        if (!parsed || parsed->family != 4) return std::nullopt;
        std::array<std::uint8_t, 4> ip{};
        std::copy_n(parsed->address.begin(), 4, ip.begin());
        return ip;
    }

    auto test_raw_network_hints() -> void {
        relay::endpoints::RawIpNetworkSpec spec{
            .mtu = 1350,
            .addresses = {"10.8.0.10/24", "fd00::10/64"},
            .outer_peers = {
                {4, {198, 51, 100, 8}, 443},
                {6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 198, 51, 100, 8}, 1194},
                {6, {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 443},
            },
        };
        using cli::endpoint_tun_detail::to_tun_config;
        auto initial = to_tun_config(spec, "vpn0");
        require(initial.interface_name == "vpn0" && initial.mtu == 1350 && initial.addresses == spec.addresses,
                "host interface and negotiated settings");
        auto plan = packet::build_endpoint_tun_route_plan(initial);
        require(!initial.auto_route && plan && plan->routes.empty(), "no implicit default from empty route hints");
        require(initial.exclude_routes.size() == 2 && initial.exclude_routes[0] == "198.51.100.8/32" &&
                initial.exclude_routes[1] == "2001:db8::1/128", "outer bypass deduplicates mapped IPv4 and keeps IPv6");

        spec.outer_peers = {{4, {203, 0, 113, 9}, 443}};
        spec.routes.exclude = {"192.0.2.0/24"};
        spec.routes.include = {"10.0.0.0/8"};
        auto split = to_tun_config(spec, "vpn0");
        require(split.exclude_routes == std::vector<std::string>{"192.0.2.0/24", "203.0.113.9/32"},
                "reconnect replaces outer bypass and retains split exclusions");
        plan = packet::build_endpoint_tun_route_plan(split);
        require(plan && plan->routes.size() == 1 && plan->routes.front().prefix == 8, "split include only");
        spec.routes.include.clear();
        spec.routes.default_v4 = true;
        plan = packet::build_endpoint_tun_route_plan(to_tun_config(spec, "vpn0"));
        require(plan && plan->routes.size() == 2 && std::ranges::all_of(plan->routes,
                [](auto const& route) { return route.family == 4 && route.prefix == 1; }), "explicit IPv4 redirect only");
        spec.routes.default_v6 = true;
        plan = packet::build_endpoint_tun_route_plan(to_tun_config(spec, "vpn0"));
        require(plan && plan->routes.size() == 4, "explicit dual-stack redirect");
    }

    auto test_route_planner_and_loopback() -> void {
        packet::EndpointTunConfig multi{
            .interface_name = "nx-multi0", .mtu = 1400,
            .addresses = {"10.8.0.2/24", "fd08::2/128"},
            .include_routes = {"10.8.0.0/24"}, .auto_route = false,
        };
        auto plan1 = packet::build_endpoint_tun_route_plan(multi);
        require(plan1 && plan1->addresses.size() == 2 && plan1->routes.size() == 1 && plan1->routes[0].family == 4,
                "multi-address & explicit-only IPv4 include does not synthesize IPv6 default route");

        packet::EndpointTunConfig auto_cfg{
            .interface_name = "nx-auto0", .mtu = 1400,
            .addresses = {"10.8.0.2/32", "fd08::2/128"},
            .exclude_routes = {"198.51.100.10/32"},
            .auto_route = true, .exclude_private = true,
        };
        auto plan2 = packet::build_endpoint_tun_route_plan(auto_cfg);
        require(plan2 && plan2->routes.size() == 4, "auto_route emits v4/1 + v6/1 capture halves");
        auto req_exc = packet::required_tun_excludes(*plan2);
        require(!req_exc.empty(), "required_tun_excludes captures outer & private bypasses");

        packet::EndpointTunConfig bad_name{.interface_name = "bad/name", .mtu = 1400, .addresses = {"10.0.0.2/24"}};
        require(!packet::build_endpoint_tun_route_plan(bad_name).has_value(), "reject invalid interface-name");
        packet::EndpointTunConfig bad_v6_mtu{.interface_name = "ok0", .mtu = 1200, .addresses = {"fd08::2/128"}};
        require(!packet::build_endpoint_tun_route_plan(bad_v6_mtu).has_value(), "reject IPv6 MTU < 1280");
        packet::EndpointTunConfig no_addr{.interface_name = "ok0", .mtu = 1400, .addresses = {}};
        require(!packet::build_endpoint_tun_route_plan(no_addr).has_value(), "reject empty addresses");

        static std::shared_ptr<packet::LoopbackTunWire> s_wire = std::make_shared<packet::LoopbackTunWire>();
        auto factory = [](packet::EndpointTunConfig const& cfg)
            -> std::expected<packet::EndpointTunPort, std::string> {
            return packet::EndpointTunPort(std::make_unique<packet::LoopbackEndpointTunDevice>(s_wire, cfg));
        };
        packet::endpoint_tun_detail::ScopedTestPortFactory hook(factory);
        auto port = packet::EndpointSystemTunDevice::open(multi);
        require(port && (*port)->device_name() == "nx-multi0" && (*port)->healthy(), "loopback open");
        s_wire->push_rx({0x45, 0x00, 0x00, 0x14});
        require((*port)->wait_readable(50ms) == packet::EndpointTunWaitResult::readable, "loopback wait_readable");
        std::array<std::uint8_t, 64> rx_buf{};
        auto rd = (*port)->read_packet(rx_buf);
        require(rd && *rd && **rd == 4, "loopback read_packet");
        require((*port)->write_packet(std::array<std::uint8_t, 4>{1, 2, 3, 4}).has_value(), "loopback write_packet");
        auto tx = s_wire->pop_tx(50ms);
        require(tx && tx->size() == 4 && (*tx)[0] == 1, "loopback pop_tx");
        static_assert(packet::tun_poll_timeout(packet::tun_wait_forever)==-1);
        static_assert(packet::tun_poll_timeout(-1ms)==0 && packet::tun_poll_timeout(50ms)==50);
        auto event_wait = [&](auto signal, packet::EndpointTunWaitResult expected) {
            std::latch entered(1);
            std::jthread reader([&] {
                entered.count_down();
                require((*port)->wait_readable(packet::tun_wait_forever)==expected,"loopback event wake");
            });
            entered.wait();
            signal();
            reader.join();
        };
        event_wait([&] { (*port)->wake(); },packet::EndpointTunWaitResult::woken);
        require((*port)->wait_readable(0ms)==packet::EndpointTunWaitResult::timeout,"loopback wake consumed");
        event_wait([] { s_wire->push_rx({7}); },packet::EndpointTunWaitResult::readable);
        auto queued=(*port)->read_packet(rx_buf);
        require(queued && *queued && **queued==1 && rx_buf[0]==7,"event-only wait preserves packet");
        multi.mtu = 1380;
        require((*port)->reconfigure(multi).has_value() && (*port)->applied_config().mtu == 1380, "loopback reconfigure");
        event_wait([&] { (*port)->close(); },packet::EndpointTunWaitResult::woken);
        require(!(*port)->healthy(), "loopback closed");
    }

    struct LoopbackSlot {
        std::shared_ptr<packet::LoopbackTunWire> srv_wire = std::make_shared<packet::LoopbackTunWire>();
        std::shared_ptr<packet::LoopbackTunWire> cli_wire = std::make_shared<packet::LoopbackTunWire>();
    };
    LoopbackSlot* g_lb_slot = nullptr;

    auto test_live_openvpn_system_tun_loopback(TempDir const& tmp) -> void {
        cli::install_vpn_dns_bridge();
        fs::path ca_crt, srv_crt, srv_key, cli_crt, cli_key;
        generate_pki(tmp.path, ca_crt, srv_crt, srv_key, cli_crt, cli_key);
        auto pw_file = tmp.path / "alice.pw";
        write_private(pw_file, "ep-tun-secret");

        for (bool alias : {false, true}) {
            LoopbackSlot slot;
            g_lb_slot = &slot;
            auto factory = [](packet::EndpointTunConfig const& cfg)
                -> std::expected<packet::EndpointTunPort, std::string> {
                auto w = cfg.interface_name == "ovpns-lb" ? g_lb_slot->srv_wire : g_lb_slot->cli_wire;
                return packet::EndpointTunPort(std::make_unique<packet::LoopbackEndpointTunDevice>(std::move(w), cfg));
            };
            packet::endpoint_tun_detail::ScopedTestPortFactory hook(factory);

            auto options = std::format(R"kdl(
                max-clients 8
                address "10.55.0.1/24"
                users {{ user "alice" password-file="{}"; }}
                push {{ routes "10.55.0.0/24"; ping 10; ping-restart 86400; }}
            )kdl", kdl_path(pw_file));
            auto srv_cfg_res = config::parse_kdl(std::format(R"kdl(
                {}
                outbounds {{ direct; }}
                endpoints {{
                    {} "ovpn-s" {{
                        system #true
                        interface-name "ovpns-lb"
                        listen host="127.0.0.1" port=11940 {}
                        transport "{}"
                        tls {{
                            certificate-file "{}"
                            private-key-file "{}"
                            client-ca-file "{}"
                            verify-client-certificate "require"
                        }}
                        {}
                    }}
                }}
                routing {{ final "direct"; }}
            )kdl", alias ? R"(libraries { - "vpn-listener" module="openvpn"; })" : "",
                alias ? "vpn-listener" : "openvpn-server", alias ? R"(network="tcp")" : "",
                alias ? "ip-listener" : "udp", kdl_path(srv_crt), kdl_path(srv_key), kdl_path(ca_crt),
                alias ? "options {" + options + "}" : options));
            require(srv_cfg_res.has_value(), srv_cfg_res ? "" : srv_cfg_res.error());
            auto srv_ep = std::get<config::IpListenerEndpoint>(srv_cfg_res->endpoints[0].config);
            require(srv_ep.stream == alias && srv_ep.application.library == "module:openvpn",
                    "native UDP and aliased TCP select the same OpenVPN module");
            srv_ep.listen_port = 0;
            cli::IpListenerRuntime ovpn_srv;
            require(ovpn_srv.configure_endpoint("ovpn-s", srv_ep).has_value(), "configure ovpn server");
            auto ports = ovpn_srv.start();
            require(ports && ports->size() == 1 && (*ports)[0] > 0 && ovpn_srv.device_name(0) == "ovpns-lb",
                    "start system openvpn-server on loopback TUN");

            {
                std::lock_guard lock(slot.srv_wire->mu);
                require(!slot.srv_wire->history.empty(), "listener opened a TUN interface");
                auto const& applied = slot.srv_wire->history.back();
                require(applied.interface_name == "ovpns-lb" && applied.mtu == srv_ep.l3.mtu &&
                        std::ranges::contains(applied.addresses, "10.55.0.1/24") &&
                        std::ranges::contains(applied.include_routes, "10.55.0.0/24"),
                        "system TUN applied the gateway and routes returned by the OpenVPN plugin");
            }

            auto client_options = std::format(R"kdl(
                server host="127.0.0.1" port={}
                transport "{}"
                authentication username="alice" password-file="{}"
            )kdl", (*ports)[0], alias ? "tcp" : "udp", kdl_path(pw_file));
            auto client_credentials = std::format(R"kdl(
                client-cert-file "{}"
                client-key-file "{}"
            )kdl", kdl_path(cli_crt), kdl_path(cli_key));
            auto cli_cfg = config::parse_kdl(std::format(R"kdl(
                {}
                outbounds {{ direct; }}
                endpoints {{
                    {} "ovpn-c" {{
                        system #true
                        interface-name "ovpnc-lb"
                        connect-timeout-ms 4000
                        {}
                        {} {{
                            server-name "localhost"
                            ca-file "{}"
                            verify #true
                            {}
                        }}
                        {}
                    }}
                }}
                routing {{ final "ovpn-c"; }}
            )kdl", alias ? R"(libraries { - "vpn-client" module="openvpn"; })" : "",
                alias ? "vpn-client" : "openvpn-client",
                alias ? "options {" + client_options + "}" : client_options,
                alias ? "host-tls" : "tls", kdl_path(ca_crt),
                alias ? "" : client_credentials, alias ? client_credentials : ""));
            require(cli_cfg.has_value(), cli_cfg ? "" : cli_cfg.error());
            auto const& client = cli_cfg->endpoints.front();
            require(alias ? client.kind() == config::EndpointKind::plugin :
                    client.kind() == config::EndpointKind::tls_ip && client.type_name() == "openvpn-client",
                    "TCP uses the generic plugin client binding");

            cli::EndpointSystemTunRuntime sys_rt;
            require(sys_rt.configure_endpoint(cli_cfg->endpoints[0], *cli_cfg, 1).has_value(), "configure system openvpn-client");
            require(sys_rt.start(nullptr).has_value(), "start system openvpn-client");

            std::optional<std::array<std::uint8_t, 4>> assigned_v4;
            for (int attempt = 0; attempt < 200; ++attempt) {
                {
                    std::lock_guard lk(slot.cli_wire->mu);
                    if (!slot.cli_wire->history.empty()) {
                        for (auto const& a : slot.cli_wire->history.back().addresses) {
                            if ((assigned_v4 = parse_v4_cidr_ip(a))) break;
                        }
                    }
                }
                if (assigned_v4) break;
                std::this_thread::sleep_for(20ms);
            }
            require(assigned_v4.has_value(), "PUSH_REPLY opened client loopback TUN with assigned IPv4");
            require(sys_rt.healthy() && ovpn_srv.healthy(), "both system TUN runtimes healthy");

            // Verify Client TUN -> OpenVPN Client -> OpenVPN Server -> Server TUN packet path.
            auto c2s = make_ipv4_udp(*assigned_v4, {10, 55, 0, 1}, 40001, 5555, "ping-c2s");
            slot.cli_wire->push_rx(c2s);
            auto arrived_srv = slot.srv_wire->pop_tx(2000ms);
            require(arrived_srv && *arrived_srv == c2s, "IPv4 packet forwarded from client TUN to server TUN");

            // Verify Server TUN -> OpenVPN Server -> OpenVPN Client -> Client TUN reply path.
            auto s2c = make_ipv4_udp({10, 55, 0, 1}, *assigned_v4, 5555, 40001, "pong-s2c");
            slot.srv_wire->push_rx(s2c);
            auto arrived_cli = slot.cli_wire->pop_tx(2000ms);
            require(arrived_cli && *arrived_cli == s2c, "IPv4 reply forwarded from server TUN to client TUN");

            // Cross two batch boundaries, with an unleased destination between valid packets.
            std::vector<std::vector<std::uint8_t>> burst;
            {
                std::lock_guard lock(slot.srv_wire->mu);
                for (int i = 0; i < 65; ++i) {
                    if (i == 17) slot.srv_wire->rx_queue.push_back(
                        make_ipv4_udp({10, 55, 0, 1}, {10, 55, 0, 254}, 5555, 40001, "unleased"));
                    burst.push_back(make_ipv4_udp({10, 55, 0, 1}, *assigned_v4, 5555, 40001, std::to_string(i)));
                    slot.srv_wire->rx_queue.push_back(burst.back());
                }
            }
            slot.srv_wire->cv.notify_all();
            for (auto const& expected : burst) {
                auto pkt = slot.cli_wire->pop_tx(2000ms);
                require(pkt && *pkt == expected, "batched server packets retain order across leases");
            }

            // Verify /v1/endpoints snapshot captures live system TUN status & interface name.
            auto rt_health = cli::run_detail::EndpointRuntimeHealth{
                .ip_listeners = &ovpn_srv, .system_endpoints = &sys_rt};
            auto rows = cli::run_detail::build_endpoints_snapshot(*cli_cfg, rt_health);
            require(rows.size() == 1 && rows[0].system && rows[0].interface_name == "ovpnc-lb" && rows[0].state == "running",
                    "endpoints snapshot reports running system openvpn-client");

            auto server_rows = cli::run_detail::build_endpoints_snapshot(*srv_cfg_res, rt_health);
            require(server_rows.size() == 1 && server_rows[0].role == "server" && server_rows[0].peers == 1 &&
                    server_rows.front().interface_name == "ovpns-lb", "live IP listener status");
            sys_rt.stop();
            ovpn_srv.stop();
            require(ovpn_srv.drained(), "stop drains listener and accepted streams");
            g_lb_slot = nullptr;
        }
    }

    auto test_reload_compatibility_all_7_endpoints(TempDir const& tmp) -> void {
        auto key = tmp.path / "s.key";
        auto pub = tmp.path / "s.pub";
        auto crt = tmp.path / "c.crt";
        write_private(key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        write_private(pub, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=");
        write_private(crt, "cert-v1");
        auto kdl = std::format(R"kdl(
dns {{ servers {{ local "dns0"; }}; final "dns0"; }}
outbounds {{ outbound "direct" type="direct"; outbound "hop1" type="vless" {{ server host="198.51.100.50" port=443; authentication {{ uuid-file "{}"; }}; tls {{ server-name "hop.test"; ca-file "{}"; verify #true; }}; }}; }}
endpoints {{
    wireguard "wg0" {{ system #true; interface-name "wg-s0"; detour "hop1"; private-key-file "{}"; local-address "10.1.0.2/32"; peer {{ server host="198.51.100.2" port=51820; peer-public-key-file "{}"; }}; }}
    tailscale "ts0" {{ system #true; interface-name "ts-s0"; ephemeral #true; auth-key-file "{}"; }}
    openvpn-client "ovc0" {{ system #true; interface-name "ovc-s0"; server host="198.51.100.3" port=1194; tls {{ server-name "v"; ca-file "{}"; }}; }}
    openvpn-server "ovs0" {{ system #true; interface-name "ovs-s0"; listen host="127.0.0.1" port=11941; address "10.9.0.1/24"; tls {{ certificate-file "{}"; private-key-file "{}"; }}; }}
    openconnect "oc0" {{ system #true; interface-name "oc-s0"; server host="198.51.100.4" port=443; tls {{ server-name "c"; ca-file "{}"; }}; authentication {{ cookie-file "{}"; }}; }}
    masque-client "mqc0" {{ system #true; interface-name "mqc-s0"; server host="198.51.100.5" port=443; local-address "10.2.0.2/32"; authentication {{ bearer-file "{}"; }}; tls {{ server-name "m"; ca-file "{}"; }}; }}
    masque-server "mqs0" {{ system #true; interface-name "mqs-s0"; listen host="127.0.0.1" port=4443; address "10.3.0.1/24"; authentication {{ bearer-file "{}"; }}; tls {{ certificate-file "{}"; private-key-file "{}"; }}; }}
}}
routing {{ final "direct"; }}
)kdl",
            kdl_path(pub), kdl_path(crt), kdl_path(key), kdl_path(pub), kdl_path(crt), kdl_path(crt),
            kdl_path(crt), kdl_path(key), kdl_path(crt), kdl_path(crt), kdl_path(crt),
            kdl_path(crt), kdl_path(crt), kdl_path(crt), kdl_path(key));

        auto defaults = kdl;
        constexpr std::string_view flag = "system #true;";
        for (auto pos = defaults.find(flag); pos != std::string::npos; pos = defaults.find(flag, pos))
            defaults.erase(pos, flag.size());
        auto userspace = config::parse_kdl(defaults);
        require(userspace.has_value(), userspace ? "" : userspace.error());
        require(userspace->endpoints.size() == 7 && std::ranges::none_of(userspace->endpoints,
                [](auto const& endpoint) { return endpoint.is_system(); }), "system defaults to false");

        auto base = config::parse_kdl(kdl);
        require(base.has_value(), base ? "" : "parse 7-endpoint KDL: " + base.error());
        require(cli::system_endpoints_reload_compatible(*base, *base), "7-endpoint identity compatible");

        // Reparse the user-visible input so each candidate changes both
        // host metadata and any projected, module-owned options.
        auto incompatible = [&](std::string_view from, std::string_view to, std::string_view reason) {
            auto edited = kdl;
            auto at = edited.find(from);
            require(at != std::string::npos && edited.find(from, at + from.size()) == std::string::npos,
                    "one unambiguous KDL fixture field");
            edited.replace(at, from.size(), to);
            auto candidate = config::parse_kdl(edited);
            require(candidate.has_value(), candidate ? "" : candidate.error());
            require(!cli::system_endpoints_reload_compatible(*base, *candidate), reason);
        };
        incompatible(R"(interface-name "wg-s0")", R"(interface-name "wg-s0"; mtu 1380)", "wg change requires restart");
        incompatible("ephemeral #true", "ephemeral #true; accept-routes #true", "ts change requires restart");
        incompatible("port=1194;", "port=1195;", "ovpn-client change requires restart");
        incompatible(R"(interface-name "ovs-s0")", R"(interface-name "ovs-s0"; mtu 1360)", "ovpn-server system change requires restart");
        incompatible(R"("198.51.100.4" port=443)", R"("198.51.100.4" port=8443)", "openconnect change requires restart");
        incompatible(R"(interface-name "mqc-s0")", R"(interface-name "mqc-s0"; mtu 1350)", "masque-client change requires restart");
        incompatible("port=4443;", "port=4444;", "masque-server change requires restart");
        incompatible(R"("198.51.100.50" port=443)", R"("198.51.100.50" port=8443)", "wg detour hop change requires restart");

        auto fp1 = cli::system_endpoint_secrets_fingerprint(*base);
        require(fp1.has_value(), "initial secrets fingerprint");
        write_private(crt, "cert-v2");
        auto fp2 = cli::system_endpoint_secrets_fingerprint(*base);
        require(fp2.has_value() && *fp2 != *fp1, "rotating endpoint secret invalidates fingerprint");
    }
}

auto main() -> int {
    TempDir tmp;
    test_raw_network_hints();
    test_route_planner_and_loopback();
    test_live_openvpn_system_tun_loopback(tmp);
    test_reload_compatibility_all_7_endpoints(tmp);
    std::cout << "endpoint_system_tun_unit: ALL PASSED\n";
    return 0;
}
