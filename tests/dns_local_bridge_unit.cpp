#include <cerrno>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

import std;
import capy;
import corosio;
import config;
import cli.dns_transports;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import glaze;
import provider.workspace_compose;
import provider.workspace_types;

namespace {
    auto get_be16(std::uint8_t const* p) -> std::uint16_t {
        return static_cast<std::uint16_t>((std::uint16_t{p[0]} << 8) | p[1]);
    }
    auto get_be32(std::uint8_t const* p) -> std::uint32_t {
        return (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) |
               (std::uint32_t{p[2]} << 8) | std::uint32_t{p[3]};
    }
    auto put_be16(std::uint8_t* p, std::uint16_t v) -> void {
        p[0] = static_cast<std::uint8_t>(v >> 8);
        p[1] = static_cast<std::uint8_t>(v & 0xffu);
    }
    auto put_be32(std::uint8_t* p, std::uint32_t v) -> void {
        p[0] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
        p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
        p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
        p[3] = static_cast<std::uint8_t>(v & 0xffu);
    }

    auto read_exact(int fd, std::uint8_t* buf, std::size_t n) -> bool {
        std::size_t got = 0;
        while (got < n) {
            auto r = ::recv(fd, buf + got, n - got, 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return false;
            got += static_cast<std::size_t>(r);
        }
        return true;
    }

    auto write_exact(int fd, std::uint8_t const* buf, std::size_t n) -> bool {
        std::size_t sent = 0;
        while (sent < n) {
            auto w = ::send(fd, buf + sent, n - sent, 0);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return false;
            sent += static_cast<std::size_t>(w);
        }
        return true;
    }

    auto build_a_response(std::span<std::uint8_t const> req_wire, std::array<std::uint8_t, 4> ip) -> std::vector<std::uint8_t> {
        // Echo header + question (assume single question, no OPT needed), set QR=1 RD=1 RA=1 ANCOUNT=1.
        auto parsed = dns::parse_query(req_wire);
        if (!parsed) return {};
        auto base = dns::encode_query(dns::QueryMessage{parsed->id, 0x0100u, parsed->question, {}});
        if (!base) return {};
        (*base)[2] = 0x81;
        (*base)[3] = 0x80; // QR=1 RD=1 RA=1
        (*base)[6] = 0;
        (*base)[7] = 1; // ANCOUNT = 1
        // Answer: ptr to offset 12, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, RDATA=ip
        base->insert(base->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 60, 0x00, 0x04,
            ip[0], ip[1], ip[2], ip[3]});
        return std::move(*base);
    }
}

int main() {
    // 1. KDL config parsing checks
    {
        auto ok = config::parse_kdl(R"kdl(
            schema-version 1
            role "client"
            inbounds {
                inbound "in" type="socks5" {
                    listen host="127.0.0.1" port=1080
                    authentication "none"
                }
            }
            outbounds { outbound "direct" type="direct" }
            dns {
                servers { server "android-local" type="local" bridge-socket="/tmp/nexus-d.sock" }
                final "android-local"
            }
            routing { final "direct" }
        )kdl");
        if (!ok || !ok->dns || ok->dns->servers.size() != 1) return 1;
        auto const& s = ok->dns->servers[0];
        if (s.kind != config::DnsServerKind::local_bridge || s.bridge_socket != "/tmp/nexus-d.sock") return 2;

        auto bad_rel = config::parse_kdl(R"kdl(
            schema-version 1
            role "client"
            inbounds {
                inbound "in" type="socks5" {
                    listen host="127.0.0.1" port=1080
                    authentication "none"
                }
            }
            outbounds { outbound "direct" type="direct" }
            dns {
                servers { server "local" type="local" bridge-socket="relative.sock" }
                final "local"
            }
            routing { final "direct" }
        )kdl");
        if (bad_rel) return 3;
    }

    // 2. Workspace v2 compiler emits bridge-socket for Android local DNS
    {
        provider::Workspace ws{};
        provider::WorkspaceOutbound ob{};
        ob.id = "ob_1"; ob.tag = "ob-1"; ob.name = "Node 1";
        ob.node.protocol = "socks5"; ob.node.server = "198.51.100.1"; ob.node.port = 1080;
        ob.node.tls.enabled = false;
        ws.outbounds.push_back(std::move(ob));
        ws.groups.push_back({.id = "grp_proxy", .tag = "proxy", .name = "Proxy", .mode = "selector",
                             .static_members = {"ob_1"}, .selected_target = "ob_1"});
        ws.routing_schemes.push_back({.id = "rs_default", .name = "Default", .default_target = "grp_proxy"});
        ws.active_routing_scheme_id = "rs_default";
        ws.dns.mode = "simple";
        ws.dns.simple.direct_dns = {"local"};
        provider::HostConfig host{};
        host.platform = "android";
        host.inbounds = {{.tag = "mixed-in", .type = "mixed", .listen = "127.0.0.1:10808"}};
        host.android.protect_socket_path = "/data/user/0/org.nexus.android/no_backup/p.sock";
        host.android.dns_bridge_socket_path = "/data/user/0/org.nexus.android/no_backup/d.sock";
        auto ws_json = glaze::write_json(ws);
        auto host_json = glaze::write_json(host);
        if (!ws_json || !host_json) return 4;
        auto res = provider::compose_workspace(*ws_json, *host_json, {});
        if (!res.ok) {
            for (auto const& e : res.errors) std::cerr << "compose error: " << e << '\n';
            return 4;
        }
        if (res.kdl.find("type=\"local\" bridge-socket=\"/data/user/0/org.nexus.android/no_backup/d.sock\"") == std::string::npos)
            return 5;
        auto parsed_kdl = config::parse_kdl(res.kdl);
        if (!parsed_kdl || !parsed_kdl->dns) return 20;
    }

    // 3. End-to-end loopback UDS wire framing test (matching AndroidDnsBridge.kt DnsBridgeCodec)
    auto const sock_path = "/tmp/nexus-dns-bridge-" + std::to_string(::getpid()) + ".sock";
    ::unlink(sock_path.c_str());
    struct Cleanup { std::string p; ~Cleanup() { ::unlink(p.c_str()); } } cleanup{sock_path};

    int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return 6;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::ranges::copy(sock_path, addr.sun_path);
    if (::bind(srv, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) < 0 || ::listen(srv, 8) < 0) {
        ::close(srv);
        return 7;
    }

    // Serve 5 sequential requests with distinct scenarios:
    // 0: OK (198.51.100.42), 1: NO_NETWORK, 2: TIMEOUT, 3: DNS_ERROR, 4: mismatched req_id
    std::jthread server_thread([srv]() {
        for (int idx = 0; idx < 5; ++idx) {
            int c = ::accept(srv, nullptr, nullptr);
            if (c < 0) break;
            std::array<std::uint8_t, 10> hdr{};
            if (read_exact(c, hdr.data(), hdr.size())) {
                auto const req_id = get_be32(hdr.data());
                auto const wire_len = get_be16(hdr.data() + 8);
                std::vector<std::uint8_t> wire(wire_len);
                if (wire_len >= 12 && wire_len <= 4096 && read_exact(c, wire.data(), wire_len)) {
                    std::array<std::uint8_t, 11> rhdr{};
                    std::vector<std::uint8_t> ans;
                    std::uint32_t resp_id = (idx == 4) ? (req_id + 99) : req_id;
                    std::uint8_t status = 0;
                    std::uint32_t err_code = 0;
                    if (idx == 0) {
                        status = 0;
                        ans = build_a_response(wire, {198, 51, 100, 42});
                    } else if (idx == 1) {
                        status = 1; // NO_NETWORK
                    } else if (idx == 2) {
                        status = 2; // TIMEOUT
                    } else if (idx == 3) {
                        status = 3; // DNS_ERROR
                        err_code = 5;
                    } else {
                        status = 0;
                        ans = build_a_response(wire, {198, 51, 100, 42});
                    }
                    put_be32(rhdr.data(), resp_id);
                    rhdr[4] = status;
                    put_be32(rhdr.data() + 5, err_code);
                    put_be16(rhdr.data() + 9, static_cast<std::uint16_t>(ans.size()));
                    (void)write_exact(c, rhdr.data(), rhdr.size());
                    if (!ans.empty()) (void)write_exact(c, ans.data(), ans.size());
                }
            }
            ::close(c);
        }
    });

    config::Config cfg{};
    cfg.dns.emplace();
    config::DnsServer ds{};
    ds.name = "android-local";
    ds.kind = config::DnsServerKind::local_bridge;
    ds.bridge_socket = sock_path;
    cfg.dns->servers.push_back(ds);
    cfg.dns->final = 0;

    auto transports = cli::prepare_dns_transports(cfg);
    if (!transports || transports->size() != 1 || !(*transports)[0]) return 8;
    auto const& query_fn = *(*transports)[0];

    corosio::io_context io;
    dns::InputBudget budget(65536);
    std::stop_source stop;
    int test_rc = 0;

    auto run_all = [&]() -> capy::task<> {
        dns::QueryMessage q{0x2233u, 0x0100u, {"captive.example", 1, 1}, {}};
        auto const dl = std::chrono::steady_clock::now() + std::chrono::seconds(3);

        // 0: OK
        auto r0 = co_await query_fn(io, {}, q, 0x2233u, dl, budget, stop.get_token());
        if (!r0) {
            std::cerr << "r0 failed err=" << static_cast<int>(r0.error()) << '\n';
            test_rc = 10; co_return;
        }
        if (r0->records.size() != 1 || r0->records[0].type != 1 || r0->records[0].data_length != 4) {
            std::cerr << "r0 bad records=" << r0->records.size() << '\n';
            test_rc = 10; co_return;
        }
        auto const off = r0->records[0].data_offset;
        if (r0->wire[off] != 198 || r0->wire[off + 1] != 51 || r0->wire[off + 2] != 100 || r0->wire[off + 3] != 42) {
            test_rc = 11; co_return;
        }

        // 1: NO_NETWORK -> transport
        auto r1 = co_await query_fn(io, {}, q, 0x2234u, dl, budget, stop.get_token());
        if (r1 || r1.error() != dns::detail::UdpError::transport) { test_rc = 12; co_return; }

        // 2: TIMEOUT -> timeout
        auto r2 = co_await query_fn(io, {}, q, 0x2235u, dl, budget, stop.get_token());
        if (r2 || r2.error() != dns::detail::UdpError::timeout) { test_rc = 13; co_return; }

        // 3: DNS_ERROR -> transport
        auto r3 = co_await query_fn(io, {}, q, 0x2236u, dl, budget, stop.get_token());
        if (r3 || r3.error() != dns::detail::UdpError::transport) { test_rc = 14; co_return; }

        // 4: Mismatched req_id -> protocol
        auto r4 = co_await query_fn(io, {}, q, 0x2237u, dl, budget, stop.get_token());
        if (r4 || r4.error() != dns::detail::UdpError::protocol) { test_rc = 15; co_return; }
    };

    capy::run_async(io.get_executor())(run_all());
    (void)io.run();
    ::shutdown(srv, SHUT_RDWR);
    ::close(srv);
    server_thread.join();
    if (test_rc != 0) return test_rc;

    std::cout << "Android d.sock local DNS bridge tests passed\n";
    return 0;
}
