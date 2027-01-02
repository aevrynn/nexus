#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

import std;
import capy;
import corosio;
import cli.control;
import cli.dns_cache_unified;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_control;
import cli.proxy_control_operations;
import cli.proxy_listener;
import cli.route_files;
import cli.udp_enabled;
import config;
import crypto;
import dns.address_sequence;
import dns.local_config;
import dns.message;
import dns.message_cache;
import dns.message_exchange;
import dns.shared_cache;
import dns.shared_coordinator;
import platform.wall_clock;
import relay;
import relay.principal_limits;
import rules;
import relay.plugin;
import plugin.shadowsocks.client;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.wire;
import state.maintenance;
#include "support/shadowsocks_udp.hpp"
#include "support/shadowsocks_listener.hpp"

namespace io = ::corosio;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL [dns-resolver-audit]: " << msg << '\n'; ++g_failures; }
    }
    struct TempDir {
        fs::path path;
        explicit TempDir(std::string_view tag) {
            static std::atomic<std::uint64_t> seq{0};
            path = fs::temp_directory_path() / std::format("{}-{}-{}", tag, static_cast<unsigned long>(::getpid()), ++seq);
            fs::create_directories(path); ::chmod(path.c_str(), 0700);
        }
        ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
    };
    struct Fd {
        int fd = -1; explicit Fd(int v = -1) noexcept : fd(v) {}
        Fd(Fd&& o) noexcept : fd(std::exchange(o.fd, -1)) {}
        auto operator=(Fd&& o) noexcept -> Fd& { if (this != &o) { if (fd >= 0) ::close(fd); fd = std::exchange(o.fd, -1); } return *this; }
        ~Fd() { if (fd >= 0) ::close(fd); }
        Fd(Fd const&) = delete; auto operator=(Fd const&) -> Fd& = delete;
    };
    auto addr4(std::array<std::uint8_t, 4> ip, std::uint16_t port) -> sockaddr_in {
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(port); std::memcpy(&sa.sin_addr, ip.data(), 4); return sa;
    }
    auto bind_udp(std::array<std::uint8_t, 4> ip, std::uint16_t port = 0) -> std::pair<Fd, std::uint16_t> {
        Fd s(::socket(AF_INET, SOCK_DGRAM, 0)); auto sa = addr4(ip, port); socklen_t len = sizeof(sa);
        check(s.fd >= 0 && ::bind(s.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 && ::getsockname(s.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "bind udp");
        return {std::move(s), ntohs(sa.sin_port)};
    }
    auto wait_readable(int fd, int timeout_ms) -> bool {
        for (auto end = Clock::now() + std::chrono::milliseconds(timeout_ms);;) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
            if (rem <= 0) return false;
            pollfd p{fd, POLLIN, 0}; int r = ::poll(&p, 1, static_cast<int>(rem));
            if (r < 0 && errno == EINTR) continue; return r > 0 && (p.revents & POLLIN) != 0;
        }
    }
    auto make_dns_reply(std::span<std::uint8_t const> req, std::array<std::uint8_t, 4> ip, std::uint32_t ttl = 300) -> std::vector<std::uint8_t> {
        auto parsed = dns::parse_query(req); if (!parsed) return {};
        auto wire = dns::make_query(parsed->id, parsed->question); if (!wire) return {};
        (*wire)[2] = 0x81; (*wire)[3] = 0x80;
        if (parsed->question.type == 1) {
            (*wire)[6] = 0x00; (*wire)[7] = 0x01;
            wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, static_cast<std::uint8_t>(ttl >> 24),
                static_cast<std::uint8_t>(ttl >> 16), static_cast<std::uint8_t>(ttl >> 8), static_cast<std::uint8_t>(ttl),
                0x00, 0x04, ip[0], ip[1], ip[2], ip[3]});
        } else {
            (*wire)[9] = 0x01; // Authority root SOA for clean NODATA (not indeterminate)
            wire->insert(wire->end(), {0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x16,
                0x00, 0x00, 0,0,0,1, 0,0,0,60, 0,0,0,60, 0,0,0,60, 0,0,0,60});
        }
        return *wire;
    }

    struct MockDnsServer {
        Fd sock; std::uint16_t port = 0; std::atomic<std::uint32_t> ip_packed{0};
        std::atomic<bool> stop{false}; std::atomic<unsigned> total_hits{0}, a_hits{0}; std::jthread thr;
        auto set_ip(std::array<std::uint8_t, 4> ip) noexcept -> void {
            ip_packed.store((std::uint32_t(ip[0]) << 24) | (std::uint32_t(ip[1]) << 16) | (std::uint32_t(ip[2]) << 8) | ip[3], std::memory_order_release);
        }
        auto get_ip() const noexcept -> std::array<std::uint8_t, 4> {
            auto v = ip_packed.load(std::memory_order_acquire);
            return {static_cast<std::uint8_t>(v >> 24), static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v)};
        }
        explicit MockDnsServer(std::array<std::uint8_t, 4> initial) {
            set_ip(initial); auto [s, p] = bind_udp({127, 0, 0, 1}, 0); sock = std::move(s); port = p;
            thr = std::jthread([this] {
                std::array<std::uint8_t, 1500> buf{};
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                    auto n = ::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n <= 0) continue;
                    auto span = std::span(buf.data(), static_cast<std::size_t>(n));
                    auto parsed = dns::parse_query(span);
                    total_hits.fetch_add(1, std::memory_order_relaxed);
                    if (parsed && parsed->question.type == 1) a_hits.fetch_add(1, std::memory_order_relaxed);
                    auto reply = make_dns_reply(span, get_ip(), 300);
                    if (!reply.empty()) (void)::sendto(sock.fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            });
        }
        ~MockDnsServer() { stop.store(true, std::memory_order_relaxed); }
    };

    struct LoopbackTcpBanner {
        Fd sock; std::uint16_t port = 0; std::string banner; std::atomic<bool> stop{false}; std::jthread thr;
        LoopbackTcpBanner(std::array<std::uint8_t, 4> ip, std::uint16_t bind_port, std::string text) : banner(std::move(text)) {
            sock = Fd(::socket(AF_INET, SOCK_STREAM, 0)); int one = 1;
            ::setsockopt(sock.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            auto sa = addr4(ip, bind_port); socklen_t len = sizeof(sa);
            check(sock.fd >= 0 && ::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 &&
                  ::listen(sock.fd, 16) == 0 && ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "tcp banner");
            port = ntohs(sa.sin_port);
            thr = std::jthread([this] {
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    Fd cli(::accept(sock.fd, nullptr, nullptr));
                    if (cli.fd >= 0) (void)::send(cli.fd, banner.data(), banner.size(), MSG_NOSIGNAL);
                }
            });
        }
        ~LoopbackTcpBanner() { stop.store(true, std::memory_order_relaxed); }
    };

    struct LoopbackUdpBanner {
        Fd sock; std::uint16_t port = 0; std::string reply; std::atomic<bool> stop{false}; std::jthread thr;
        LoopbackUdpBanner(std::array<std::uint8_t, 4> ip, std::uint16_t bind_port, std::string text) : reply(std::move(text)) {
            auto [s, p] = bind_udp(ip, bind_port); sock = std::move(s); port = p;
            thr = std::jthread([this] {
                std::array<char, 512> buf{};
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                    if (::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen) >= 0)
                        (void)::sendto(sock.fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            });
        }
        ~LoopbackUdpBanner() { stop.store(true, std::memory_order_relaxed); }
    };

    auto socks5_connect_banner(std::uint16_t proxy_port, std::string_view host, std::uint16_t dst_port) -> std::string {
        Fd fd(::socket(AF_INET, SOCK_STREAM, 0)); if (fd.fd < 0) return {};
        timeval tv{.tv_sec = 4, .tv_usec = 0};
        ::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        auto sa = addr4({127, 0, 0, 1}, proxy_port);
        if (::connect(fd.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) return {};
        auto write_all = [&](std::span<std::uint8_t const> d) {
            for (std::size_t off = 0; off < d.size();) { auto n = ::send(fd.fd, d.data() + off, d.size() - off, MSG_NOSIGNAL); if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n); }
            return true;
        };
        auto read_exact = [&](std::span<std::uint8_t> d) {
            for (std::size_t off = 0; off < d.size();) { auto n = ::recv(fd.fd, d.data() + off, d.size() - off, 0); if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n); }
            return true;
        };
        std::array<std::uint8_t, 3> greet{5, 1, 0}; std::array<std::uint8_t, 2> gresp{};
        if (!write_all(greet) || !read_exact(gresp) || gresp[0] != 5 || gresp[1] != 0) return {};
        std::vector<std::uint8_t> req{5, 1, 0, 3, static_cast<std::uint8_t>(host.size())};
        req.insert(req.end(), host.begin(), host.end());
        req.push_back(static_cast<std::uint8_t>(dst_port >> 8)); req.push_back(static_cast<std::uint8_t>(dst_port & 0xff));
        std::array<std::uint8_t, 4> hdr{};
        if (!write_all(req) || !read_exact(hdr) || hdr[0] != 5 || hdr[1] != 0) return {};
        std::size_t rem = hdr[3] == 1 ? 6 : hdr[3] == 4 ? 18 : 0;
        if (hdr[3] == 3) { std::array<std::uint8_t, 1> l{}; if (!read_exact(l)) return {}; rem = l[0] + 2; }
        std::vector<std::uint8_t> tail(rem); if (rem && !read_exact(tail)) return {};
        std::string out; std::array<char, 256> buf{};
        for (;;) { auto n = ::recv(fd.fd, buf.data(), buf.size(), 0); if (n < 0 && errno == EINTR) continue; if (n <= 0) break; out.append(buf.data(), static_cast<std::size_t>(n)); }
        return out;
    }

    struct SocksHost {
        config::Config cfg;
        std::unique_ptr<relay::SharedDnsGeneration> dns_gen;
        std::vector<cli::run_detail::Listener> listeners;
        std::uint16_t port = 0; std::atomic<bool> stop{false}; std::jthread thr;
        ~SocksHost() {
            if (stop.exchange(true)) return;
            for (auto& l : listeners) if (l.server) l.server->executor_context().stop();
            if (thr.joinable()) thr.join();
            for (auto& l : listeners) if (l.server) l.server->stop();
        }
    };

    auto start_socks_host(std::string_view kdl,
                          std::function<void(relay::SharedDnsGeneration&, config::Config const&)> before_seal = {},
                          std::function<void(relay::SharedDnsGeneration&)> after_seal = {}) -> std::unique_ptr<SocksHost> {
        auto parsed = config::parse_kdl(kdl);
        check(bool(parsed), parsed ? "parse_kdl" : std::format("parse_kdl: {}", parsed.error()));
        if (!parsed) return nullptr;
        auto h = std::make_unique<SocksHost>(); h->cfg = std::move(*parsed);
        auto rf = route_config::load_route_files(h->cfg, ""); auto dt = cli::prepare_dns_transports(h->cfg);
        auto srv = relay::Server::create();
        check(bool(rf) && bool(dt) && bool(srv), "prepare socks host");
        if (!rf || !dt || !srv) return nullptr;
        relay::plugin::Resources resources; relay::PrincipalRegistry principals;
        auto no_keys = [](std::unique_ptr<relay::ListenerKeys>) {};
        auto ok = cli::run_detail::configure_listener(**srv, h->cfg, h->cfg.inbounds[0], *dt, *rf, resources, no_keys, principals);
        check(bool(ok), ok ? "configure_listener" : std::format("configure_listener: {}", ok.error()));
        if (!ok) return nullptr;
        h->dns_gen = std::make_unique<relay::SharedDnsGeneration>(1, 1, 0);
        check(bool((*srv)->bind_shared_dns(*h->dns_gen, 0, 0)), "bind_shared_dns");
        if (before_seal) before_seal(*h->dns_gen, h->cfg);
        h->dns_gen->seal();
        if (after_seal) after_seal(*h->dns_gen);
        if (!(*srv)->set_proxy_request("module:socks5")) std::abort();
        auto bound = (*srv)->start(0, relay::Inbound::request, 1, false, std::array<std::uint8_t, 16>{127, 0, 0, 1});
        check(bool(bound), "start socks5"); if (!bound) return nullptr;
        h->port = *bound;
        h->listeners.push_back(cli::run_detail::make_listener(std::move(*srv), h->cfg.inbounds[0]));
        h->thr = std::jthread([raw = h.get()] {
            while (!raw->stop.load(std::memory_order_relaxed)) {
                raw->listeners[0].server->executor_context().restart();
                (void)raw->listeners[0].server->executor_context().run_for(std::chrono::milliseconds(15));
            }
        });
        return h;
    }

    // DNS-1 [P1]: Route resolve override (strategy / disable-cache) must NOT skip DNS response policy.
    auto test_dns1_resolve_override_preserves_response_policy() -> void {
        LoopbackTcpBanner predef_srv({127, 0, 0, 2}, 0, "predef"), up_srv({127, 0, 0, 3}, predef_srv.port, "upstream");
        MockDnsServer dns_srv({127, 0, 0, 3});
        auto kdl = std::format(R"kdl(
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
dns {{ servers {{ udp "up" host="127.0.0.1" port={}; }}
  rules {{
    - domain="internal.test" action="predefined" {{ record section="answer" name="@" type=1 address="127.0.0.2" ttl=60; }}
    - domain="nocache.test" action="predefined" {{ record section="answer" name="@" type=1 address="127.0.0.2" ttl=60; }}
    - domain="eval.test" action="evaluate" to="up" tag="e1"
    - domain="eval.test" match-response="e1" action="respond"
  }}; final "up"; }}
routing {{ rules sniff-timeout-ms=100 unknown="skip" udp=#true {{
    - action="resolve" strategy="prefer-ipv4" {{ domain "internal.test"; }}
    - action="resolve" disable-cache=#true {{ domain "nocache.test"; }}
    - action="resolve" strategy="ipv4-only" disable-cache=#true {{ domain "eval.test"; }}
    - action="route" to="direct"
  }}; final "direct"; }})kdl", dns_srv.port);
        auto host = start_socks_host(kdl); if (!host) return;
        check(socks5_connect_banner(host->port, "internal.test", predef_srv.port) == "predef" && dns_srv.total_hits.load() == 0, "DNS-1: resolve strategy honors predefined");
        check(socks5_connect_banner(host->port, "nocache.test", predef_srv.port) == "predef" && dns_srv.total_hits.load() == 0, "DNS-1: resolve disable-cache honors predefined");
        check(socks5_connect_banner(host->port, "eval.test", predef_srv.port) == "upstream" &&
              socks5_connect_banner(host->port, "eval.test", predef_srv.port) == "upstream" && dns_srv.a_hits.load() == 2, "DNS-1: resolve runs evaluate+respond");
    }

    // DNS-2 [P2]: Online clear-cache dns purges proxy shared address cache even without dns.listen.
    auto test_dns2_clear_cache_dns_purges_proxy_shared_cache() -> void {
        LoopbackTcpBanner b1({127, 0, 0, 1}, 0, "v1"), b2({127, 0, 0, 2}, b1.port, "v2");
        MockDnsServer dns_srv({127, 0, 0, 1});
        auto kdl = std::format(R"kdl(
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct "direct"; }}; routing {{ final "direct"; }}
dns {{ servers {{ udp "up" host="127.0.0.1" port={}; }}; final "up"; }})kdl", dns_srv.port);
        auto host = start_socks_host(kdl); if (!host) return;
        check(socks5_connect_banner(host->port, "clear.test", b1.port) == "v1" && dns_srv.a_hits.load() == 1, "DNS-2: initial cache fill");
        dns_srv.set_ip({127, 0, 0, 2});
        check(socks5_connect_banner(host->port, "clear.test", b1.port) == "v1" && dns_srv.a_hits.load() == 1, "DNS-2: cache hit before clear");
        std::optional<config::Config> running = host->cfg;
        cli::run_detail::ControlOperations ops; cli::LocalControl ctrl;
        std::array<std::string_view, 2> cmd{"clear-cache", "dns"};
        auto noop_pub = [](config::Config const&, std::string_view, std::string_view, bool) -> std::expected<bool, std::string> { return true; };
        auto res = cli::run_detail::control_request(host->listeners, running, 1, {}, cmd, noop_pub, {},
            nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl);
        check(res && *res == "cleared=dns\n", "DNS-2: clear-cache dns succeeds");
        check(socks5_connect_banner(host->port, "clear.test", b1.port) == "v2" && dns_srv.a_hits.load() == 2,
            "DNS-2: post-clear SOCKS resolve misses cache and gets v2");
    }

    auto seed_msg_cache(dns::MessageCache& cache, io::endpoint ep, std::uint64_t view, std::uint32_t scope,
                        std::string_view name, std::array<std::uint8_t, 4> ip) -> void {
        auto q = dns::make_query(0, dns::Question{std::string(name), 1, 1});
        auto ttl = name == "h0.test" ? 86400u : name == "h259.test" ? 3600u : 300u;
        auto r = make_dns_reply(*q, ip, ttl);
        check(cache.restore(dns::MessageCache::View{0, ep, false, nullptr, view, scope}, *q, std::move(r), ttl, 0, Clock::now()), "seed");
    }

    // DNS-3 [P2] & DNS-4 [P2]: >256 rows snapshot save/inspect/restore AND independent-cache scope persistence.
    auto test_dns3_and_dns4_unified_snapshot_rows_and_scope() -> void {
        TempDir root3("nexus-w38-dns3"), root4("nexus-w38-dns4");
        auto ep = io::endpoint{io::ipv4_address({127, 0, 0, 1}), 5353};
        std::array<dns::MessageUpstream, 1> ups{dns::MessageUpstream{ep, false, nullptr}};
        config::DnsRouting r3{}; r3.unified_cache_root = root3.path.string();
        r3.unified_cache_bytes = 512 * 1024; r3.message_cache_policy = "w38-rows";
        config::DnsServer s{}; s.name = "u"; s.upstream = config::DnsUpstream{{127, 0, 0, 1}, false, 5353};
        r3.servers = {s}; r3.final = 0;

        dns::MessageCache mem3, rel3;
        cli::UnifiedDnsCache u3(r3, ups);
        check(bool(u3.restore(mem3, 1)), "DNS-3: initial restore");
        for (int i = 0; i < 260; ++i)
            seed_msg_cache(mem3, ep, 1, 0, std::format("h{}.test", i), {198, 51, 100, static_cast<std::uint8_t>(i & 255)});
        seed_msg_cache(mem3, ep, 1, 1, "scoped.test", {198, 51, 100, 1});
        check(bool(u3.save(mem3, 1)), "DNS-3: save 260 rows");
        auto inv = ::state::inspect_dns(root3.path);
        check(inv.health == "ok" && inv.entries == 260, std::format("DNS-3: inspect ok & 260 ({} {})", inv.health, inv.entries));
        check(bool(cli::UnifiedDnsCache(r3, ups).restore(rel3, 1)) && rel3.entry_count() == 260, "DNS-3: restore 260 rows");
        auto q0 = dns::parse_query(*dns::make_query(0, dns::Question{"h0.test", 1, 1}));
        auto q259 = dns::parse_query(*dns::make_query(0, dns::Question{"h259.test", 1, 1}));
        dns::MessageCache::View v0{0, ep, false, nullptr, 1, 0};
        check(rel3.lookup(v0, *q0, Clock::now()).has_value() && rel3.lookup(v0, *q259, Clock::now()).has_value(), "DNS-3: h0 & h259 hit");
        auto later = Clock::now() + std::chrono::seconds(7200);
        check(rel3.lookup(v0, *q0, later).has_value() && !rel3.lookup(v0, *q259, later),
              "DNS-3: 32-bit TTL survives persistence and expires independently");
        check(!rel3.lookup(v0, *q0, later + std::chrono::seconds(86400)), "DNS-3: long TTL expires");
        config::DnsRouting r4 = r3; r4.unified_cache_root = root4.path.string(); r4.message_cache_policy = "w38-rows-alt"; r3.unified_cache_root = root4.path.string();
        cli::UnifiedDnsCache u4(r4, ups), u4_off(r3, ups);
        check(u4.identity_fingerprint() != u4_off.identity_fingerprint(), "DNS-4: policy change toggles fingerprint");
    }

    // DNS-5 [P2]: local DNS scope isolation & SS-2022 native UDP shared cache (independent-cache deleted).
    auto test_dns5_independent_cache_local_and_ss_udp(TempDir const& tmp) -> void {
        {
            MockDnsServer local_dns({198, 51, 100, 31}); io::io_context ctx;
            auto snap = std::make_shared<dns::LocalSnapshot>();
            dns::LocalServer ls{}; ls.address = {127, 0, 0, 1}; ls.port = local_dns.port;
            snap->config.servers.push_back(ls); snap->config.attempts = 1;
            std::array<std::size_t, 1> caps{1};
            dns_shared::GroupSnapshot grp(caps, dns_shared::GroupSnapshot::SharedCapacity{64}, 1);
            dns_shared::GroupBinding binding(grp, 0); auto reader = grp.reader(0);
            dns_shared::Coordinator coord(16, 64); dns_shared::CoordinatorOwner owner(ctx, binding, coord);
            dns_shared::LocalViewRegistry lreg; dns_shared::LocalViewBinding lbind(lreg);
            auto run_local = [&](std::uint32_t scope) -> std::uint8_t {
                std::uint8_t out = 0;
                auto t = [&]() -> capy::task<> {
                    dns_shared::LocalCoordinatedResolver res(owner, reader, lbind, snap,
                        dns::detail::AddressStrategy::ipv4_only, 0, false, {}, {}, scope);
                    auto r = co_await res.resolve("local-indep.test", Clock::now() + std::chrono::seconds(3));
                    if (r && !r->empty() && r->front().size == 4) out = r->front().bytes[3];
                };
                ctx.restart(); capy::run_async(ctx.get_executor())(t()); (void)ctx.run_for(std::chrono::seconds(4));
                return out;
            };
            check(run_local(1) == 31 && local_dns.a_hits.load() == 1, "DNS-5a: local scope=1 -> .31");
            local_dns.set_ip({198, 51, 100, 32});
            check(run_local(2) == 32 && local_dns.a_hits.load() == 2, "DNS-5a: local scope=2 misses -> .32");
            check(run_local(1) == 31 && local_dns.a_hits.load() == 2, "DNS-5a: local scope=1 hits cache -> .31");
            owner.stop(); ctx.restart(); (void)ctx.run_for(std::chrono::seconds(1));
        }

        LoopbackUdpBanner echo1({127, 0, 0, 1}, 0, "echo-1"), echo2({127, 0, 0, 2}, echo1.port, "echo-2");
        MockDnsServer udp_dns({127, 0, 0, 1});
        auto [c1_sock, c1_port] = bind_udp({127, 0, 0, 1}, 0);
        auto [c2_sock, c2_port] = bind_udp({127, 0, 0, 1}, 0);
        auto [probe_ss, ss_port] = bind_udp({127, 0, 0, 1}, 0); probe_ss = Fd{};
        auto key_path = tmp.path / "ss-indep.key";
        { std::ofstream f(key_path, std::ios::binary); f << "AQEBAQEBAQEBAQEBAQEBAQ=="; }
        ::chmod(key_path.c_str(), 0600);
        std::array<std::uint8_t, 16> psk{}; psk.fill(0x01);
        auto kdl = std::format(R"kdl(
inbounds {{ shadowsocks "ss" {{ listen host="127.0.0.1" port={}; method "2022-blake3-aes-128-gcm"; key-file "{}"; }} }}
outbounds {{ direct "direct"; }}; routing {{ final "direct"; }}
dns {{ servers {{ udp "up" host="127.0.0.1" port={}; }}; rules {{ - source-port={} to="up"; - source-port={} to="up"; }}; final "up"; }})kdl",
            ss_port, key_path.string(), udp_dns.port, c1_port, c2_port);
        auto cfg = config::parse_kdl(kdl);
        auto files = cfg ? route_config::load_route_files(*cfg, "") : std::unexpected(std::string("cfg"));
        auto parent = relay::Server::create();
        check(bool(cfg) && bool(files) && bool(parent), "DNS-5b: setup SS UDP config");
        if (!cfg || !files || !parent) return;
        check(bool(cli::configure_outbounds(**parent, *cfg, {})), "DNS-5b: configure_outbounds");
        std::vector<cli::run_detail::Listener> listeners;
        listeners.push_back(cli::run_detail::make_listener(std::move(*parent), cfg->inbounds[0]));
        relay::SharedDnsGeneration gen(1, 2, 0); cli::NativeUdpRuntime udp;
        if (!ss_test::stage(udp, *cfg, *listeners.front().server)) { check(false, "SS UDP keys"); return; }
        check(bool(cli::run_detail::configure_native_udp(udp, *cfg, *files, listeners, {}, false)) &&
              udp.bind_shared_dns(gen, 0, 0), "DNS-5b: configure & bind SS UDP");
        gen.seal(); check(bool(udp.start()), "DNS-5b: start SS UDP");
        std::atomic<bool> stop_udp{false};
        std::jthread udp_thr([&] { while (!stop_udp.load(std::memory_order_relaxed)) udp.poll(); });
        auto send_ss = [&](int fd, std::array<std::uint8_t, 8> cid) -> std::string {
            ss_test::UdpClient cli(psk, cid);
            std::string_view dom = "udp-indep.test";
            std::vector<std::uint8_t> addr{3, static_cast<std::uint8_t>(dom.size())};
            addr.insert(addr.end(), dom.begin(), dom.end());
            addr.push_back(static_cast<std::uint8_t>(echo1.port >> 8)); addr.push_back(static_cast<std::uint8_t>(echo1.port & 0xff));
            auto wall = static_cast<std::uint64_t>(platform::WallClock::seconds());
            std::array<std::uint8_t, 4> pay{'p', 'i', 'n', 'g'};
            auto req = cli.request(addr, pay, Clock::now(), wall); if (!req) return {};
            auto dst = addr4({127, 0, 0, 1}, ss_port);
            (void)::sendto(fd, req->data(), req->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            if (!wait_readable(fd, 1500)) return {};
            std::array<std::uint8_t, 512> resp{};
            auto n = ::recvfrom(fd, resp.data(), resp.size(), 0, nullptr, nullptr); if (n <= 0) return {};
            auto pkt = cli.receive(std::span(resp).first(static_cast<std::size_t>(n)), Clock::now(), wall);
            return pkt ? std::string(reinterpret_cast<char const*>(pkt->payload.data()), pkt->payload.size()) : std::string{};
        };
        auto r1 = send_ss(c1_sock.fd, {1,2,3,4,5,6,7,8});
        check(r1 == "echo-1" && udp_dns.a_hits.load() == 1, std::format("DNS-5b: SS UDP rule 0 -> echo-1 (got='{}' hits={})", r1, udp_dns.a_hits.load()));
        udp_dns.set_ip({127, 0, 0, 2});
        auto r2 = send_ss(c2_sock.fd, {8,7,6,5,4,3,2,1});
        check(r2 == "echo-1" && udp_dns.a_hits.load() == 1, std::format("DNS-5b: SS UDP rule 1 shares cache -> echo-1 (got='{}' hits={})", r2, udp_dns.a_hits.load()));
        auto r3 = send_ss(c1_sock.fd, {9,9,9,9,1,1,1,1});
        check(r3 == "echo-1" && udp_dns.a_hits.load() == 1, std::format("DNS-5b: SS UDP rule 0 hits shared cache (got='{}' hits={})", r3, udp_dns.a_hits.load()));
        stop_udp.store(true); udp_thr.join(); (void)udp.stop();
    }

    // DNS-6 [P2]: rule_scope bit-packing never exhausts ViewRegistry/LocalViewRegistry (5000+ scopes -> 1 slot);
    // genuine 4096 distinct (endpoint, subnet) exhaustion still falls back to direct uncached query.
    auto test_dns6_view_limit_fallback_uncached() -> void {
        LoopbackTcpBanner b1({127, 0, 0, 1}, 0, "b1"), b2({127, 0, 0, 2}, b1.port, "b2");
        MockDnsServer dns_srv({127, 0, 0, 1});
        auto kdl = std::format(R"kdl(
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct "direct"; }}; routing {{ final "direct"; }}
dns {{ servers {{ udp "up" host="127.0.0.1" port={}; }}; rules {{ - domain="cached.test" to="up"; - domain="overflow.test" to="up" client-subnet="198.51.100.0/24"; }}; final "up"; }})kdl", dns_srv.port);
        std::optional<dns_shared::ViewRegistry::Profile> filler;
        auto host = start_socks_host(kdl,
            [&](relay::SharedDnsGeneration& gen, config::Config const&) {
                relay::DnsRouting d{}; relay::DnsServer s{}; s.address = {127, 0, 0, 1}; s.port = dns_srv.port;
                d.servers = {s}; d.final = 0;
                if (auto p = gen.registry().register_profile(d, 0)) filler = *p; else check(false, "DNS-6a: filler profile");
            },
            [&](relay::SharedDnsGeneration& gen) {
                io::endpoint ep{io::ipv4_address({127, 0, 0, 1}), dns_srv.port};
                std::set<std::uint64_t> scoped_ids;
                for (std::uint32_t sc = 0; sc < 5000; ++sc) {
                    auto v = filler ? gen.registry().view(*filler, ep, {}, sc) : std::unexpected(dns_shared::ViewRegistry::Error::invalid);
                    if (v) scoped_ids.insert(*v);
                }
                check(scoped_ids.size() == 5000 && gen.registry().counts().second == 1, "DNS-6a: 5000 rule_scopes share 1 ViewRegistry slot");
                for (std::uint32_t i = 0; i < 4095; ++i) {
                    dns::ClientSubnet sub{.family = 1, .prefix = 24, .address = {10, static_cast<std::uint8_t>(i >> 8), static_cast<std::uint8_t>(i & 0xff), 0}};
                    if (!filler || !gen.registry().view(*filler, ep, sub, 0)) { check(false, "DNS-6a: pre-fill 4096 views"); break; }
                }
            });
        if (!host) return;
        check(socks5_connect_banner(host->port, "cached.test", b1.port) == "b1" && dns_srv.a_hits.load() == 1, "DNS-6a: rule 0 takes slot 4096");
        dns_srv.set_ip({127, 0, 0, 2});
        check(socks5_connect_banner(host->port, "overflow.test", b1.port) == "b2" && dns_srv.a_hits.load() == 2, "DNS-6a: 4097th subnet overflows cap -> uncached");
        dns_srv.set_ip({127, 0, 0, 1});
        check(socks5_connect_banner(host->port, "overflow.test", b1.port) == "b1" && dns_srv.a_hits.load() == 3, "DNS-6a: repeated overflow remains uncached");
        dns_srv.set_ip({127, 0, 0, 2});
        check(socks5_connect_banner(host->port, "cached.test", b1.port) == "b1" && dns_srv.a_hits.load() == 3, "DNS-6a: cached rule 0 still hits its slot");

        MockDnsServer local_dns({198, 51, 100, 61}); io::io_context ctx;
        auto snap = std::make_shared<dns::LocalSnapshot>();
        snap->config.servers.push_back(dns::LocalServer{.address = {127, 0, 0, 1}, .port = local_dns.port}); snap->config.attempts = 1;
        std::array<std::size_t, 1> caps{1};
        dns_shared::GroupSnapshot grp(caps, dns_shared::GroupSnapshot::SharedCapacity{64}, 1);
        dns_shared::GroupBinding binding(grp, 0); auto reader = grp.reader(0);
        dns_shared::Coordinator coord(16, 64); dns_shared::CoordinatorOwner owner(ctx, binding, coord);
        dns_shared::LocalViewRegistry lreg; dns_shared::LocalViewBinding lbind(lreg);
        io::endpoint lep{io::ipv4_address({127, 0, 0, 1}), local_dns.port};
        for (std::uint32_t sc = 1; sc <= 5000; ++sc) if (!lbind.view(snap, lep, {}, sc)) { check(false, "DNS-6b: 5000 local scopes"); break; }
        for (std::uint32_t i = 0; i < 4095; ++i) {
            io::endpoint other{io::ipv4_address({127, 0, static_cast<std::uint8_t>((i >> 8) + 1), static_cast<std::uint8_t>(i & 0xff)}), local_dns.port};
            if (!lreg.view(snap, other, {}, 0)) { check(false, "DNS-6b: pre-fill 4096 local endpoints"); break; }
        }
        dns::ClientSubnet ov_sub{.family = 1, .prefix = 24, .address = {198, 51, 100, 0}};
        check(!lbind.view(snap, lep, ov_sub, 0).has_value(), "DNS-6b: 4097th local (endpoint,subnet) hits cap");
        std::uint8_t got = 0;
        auto task = [&]() -> capy::task<> {
            dns_shared::LocalCoordinatedResolver res(owner, reader, lbind, snap, dns::detail::AddressStrategy::ipv4_only, 0, false, {}, ov_sub, 7);
            auto r = co_await res.resolve("local-overflow.test", Clock::now() + std::chrono::seconds(3));
            if (r && !r->empty() && r->front().size == 4) got = r->front().bytes[3];
        };
        capy::run_async(ctx.get_executor())(task()); (void)ctx.run_for(std::chrono::seconds(4));
        check(got == 61 && local_dns.a_hits.load() == 1, "DNS-6b: LocalCoordinatedResolver falls back uncached on 4096 cap");
        owner.stop(); ctx.restart(); (void)ctx.run_for(std::chrono::seconds(1));
    }
}

    auto main() -> int {
        TempDir tmp("nexus-w38-dns-audit");
        test_dns1_resolve_override_preserves_response_policy(); test_dns2_clear_cache_dns_purges_proxy_shared_cache();
        test_dns3_and_dns4_unified_snapshot_rows_and_scope(); test_dns5_independent_cache_local_and_ss_udp(tmp);
        test_dns6_view_limit_fallback_uncached();
        if (g_failures) { std::cerr << "dns_resolver_audit_unit FAILED (" << g_failures << ")\n"; return 1; }
        std::println("dns_resolver_audit_unit: PASS"); return 0;
    }
